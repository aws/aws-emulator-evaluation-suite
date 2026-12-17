"""started-execution-lists-beside-earlier-with-its-terminal-status."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "started-execution-lists-beside-earlier-with-its-terminal-status"
GROUP = "execution-history"
SERVICES = ["datasync"]

_DONE = {"SUCCESS", "ERROR"}
_KEY = "reports/week-07.json"
_BODY = json.dumps({"week": 7, "rows": [[i, i * i] for i in range(40)]}).encode()
_WAIT_S = 600.0


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _bucket(ctx, s3, role: str) -> str:
    name = ctx.unique_name(f"sim2real-dsrw-{role}-").lower()
    config = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=name, **config)
    ctx.on_cleanup(_gone_ok(lambda b=name: _empty_and_drop(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_and_drop(s3, bucket: str) -> None:
    keys = [o["Key"] for p in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket) for o in p.get("Contents", [])]
    for key in keys:
        s3.delete_object(Bucket=bucket, Key=key)
    s3.delete_bucket(Bucket=bucket)


def _access_role(ctx, iam, buckets) -> str:
    """The role DataSync assumes to read and write only these two buckets."""
    name = ctx.unique_name("sim2real-dsrw-access-")
    assume = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "datasync.amazonaws.com"}}],
    }
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(assume), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=name: _drop_role(iam, r), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:ListBucketMultipartUploads"],
                "Resource": [f"arn:aws:s3:::{b}" for b in buckets],
            },
            {
                "Effect": "Allow",
                "Action": [
                    "s3:GetObject", "s3:GetObjectTagging", "s3:PutObject", "s3:PutObjectTagging",
                    "s3:DeleteObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
                ],
                "Resource": [f"arn:aws:s3:::{b}/*" for b in buckets],
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="two-buckets", PolicyDocument=json.dumps(grant))
    return role_arn


def _drop_role(iam, name: str) -> None:
    iam.delete_role_policy(RoleName=name, PolicyName="two-buckets")
    iam.delete_role(RoleName=name)


def _s3_location(ctx, ds, bucket: str, role_arn: str) -> str:
    """DataSync probes the bucket as the role, so a role IAM has not propagated yet is retried."""
    delay = 2.0
    for attempt in range(10):
        try:
            loc = ds.create_location_s3(
                S3BucketArn=f"arn:aws:s3:::{bucket}",
                S3Config={"BucketAccessRoleArn": role_arn},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["LocationArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
            continue
        ctx.on_cleanup(lambda a=loc: ds.delete_location(LocationArn=a))
        return loc
    raise AssertionError(f"CreateLocationS3 never accepted bucket {bucket!r}")


def _finished(ctx, ds, execution_arn: str) -> dict:
    """DescribeTaskExecution once the execution has reached SUCCESS or ERROR."""
    left = ctx.time_left()
    cap = _WAIT_S if left is None else max(10.0, min(_WAIT_S, left - 40.0))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        seen = ds.describe_task_execution(TaskExecutionArn=execution_arn)
        if seen["Status"] in _DONE:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"an execution was still {seen['Status']!r} after {cap:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _stop_and_settle(ctx, ds, execution_arn: str) -> None:
    if ds.describe_task_execution(TaskExecutionArn=execution_arn)["Status"] not in _DONE:
        ds.cancel_task_execution(TaskExecutionArn=execution_arn)
    _finished(ctx, ds, execution_arn)


def _listed_until(ctx, ds, task_arn: str, want, what: str) -> dict:
    """Poll ListTaskExecutions for the task until ``want(listing)`` holds; ``listing`` maps ARN to row."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(10.0, min(120.0, left - 40.0))
    deadline = time.monotonic() + cap
    while True:
        listing = {}
        for page in ds.get_paginator("list_task_executions").paginate(TaskArn=task_arn):
            for row in page["TaskExecutions"]:
                listing[row["TaskExecutionArn"]] = row
        if want(listing):
            return listing
        if time.monotonic() > deadline:
            seen = sorted(r["Status"] for r in listing.values())
            raise AssertionError(f"ListTaskExecutions never showed {what} in {cap:.0f}s; it listed {seen!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An execution appears in ListTaskExecutions once started and lists SUCCESS, as described, after
    it copies the object; a later execution then lists beside it, each with its own terminal status.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ds = ctx.client("datasync")

    source = _bucket(ctx, s3, "src")
    sink = _bucket(ctx, s3, "dst")
    s3.put_object(Bucket=source, Key=_KEY, Body=_BODY)
    role_arn = _access_role(ctx, iam, [source, sink])
    src_loc = _s3_location(ctx, ds, source, role_arn)
    dst_loc = _s3_location(ctx, ds, sink, role_arn)
    task_arn = ds.create_task(
        SourceLocationArn=src_loc,
        DestinationLocationArn=dst_loc,
        Name=ctx.unique_name("sim2real-dsrw-task-"),
        Options={"LogLevel": "OFF"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TaskArn"]
    ctx.on_cleanup(lambda t=task_arn: ds.delete_task(TaskArn=t))
    assert re.fullmatch(rf"arn:aws[a-z-]*:datasync:{ctx.region}:{ctx.account}:task/task-[0-9a-f]{{17}}", task_arn), (
        f"CreateTask returned an ARN shaped {task_arn!r}"
    )
    before = ds.list_task_executions(TaskArn=task_arn)["TaskExecutions"]
    assert before == [], f"a task that never ran lists {len(before)} executions"

    copy_arn = ds.start_task_execution(TaskArn=task_arn)["TaskExecutionArn"]
    ctx.on_cleanup(lambda e=copy_arn: _stop_and_settle(ctx, ds, e))
    assert re.fullmatch(re.escape(task_arn) + r"/execution/exec-[0-9a-f]{17}", copy_arn), (
        f"StartTaskExecution returned an ARN shaped {copy_arn!r}"
    )
    early = _listed_until(ctx, ds, task_arn, lambda rows: copy_arn in rows, "the execution just started")
    assert set(early) == {copy_arn}, f"right after one start the task lists {len(early)} executions"

    described = _finished(ctx, ds, copy_arn)
    assert described["Status"] == "SUCCESS", f"the copy ended {described['Status']!r}: {described.get('Result')!r}"
    assert described["FilesTransferred"] == 1, f"the copy reports {described['FilesTransferred']!r} files moved"
    settled = _listed_until(
        ctx, ds, task_arn, lambda rows: rows.get(copy_arn, {}).get("Status") == "SUCCESS", "the copy as SUCCESS"
    )
    entry = settled[copy_arn]
    assert entry.get("TaskMode") == described["TaskMode"], (
        f"the listed TaskMode {entry.get('TaskMode')!r} differs from the described {described['TaskMode']!r}"
    )
    landed = s3.get_object(Bucket=sink, Key=_KEY)["Body"].read()
    assert landed == _BODY, f"the destination object holds {len(landed)} bytes, expected the {len(_BODY)} written"

    later_arn = ds.start_task_execution(TaskArn=task_arn)["TaskExecutionArn"]
    ctx.on_cleanup(lambda e=later_arn: _stop_and_settle(ctx, ds, e))
    assert later_arn != copy_arn, "the second start returned the first execution's ARN"
    both = _listed_until(ctx, ds, task_arn, lambda rows: later_arn in rows, "the second execution")
    assert set(both) == {copy_arn, later_arn}, f"after a second start the task lists {len(both)} executions"
    assert both[copy_arn]["Status"] == "SUCCESS", f"the first execution now lists {both[copy_arn]['Status']!r}"

    ds.cancel_task_execution(TaskExecutionArn=later_arn)
    stopped = _finished(ctx, ds, later_arn)
    assert stopped["Status"] == "ERROR", f"the cancelled execution ended {stopped['Status']!r}"
    final = _listed_until(
        ctx, ds, task_arn, lambda rows: rows.get(later_arn, {}).get("Status") == "ERROR", "the cancelled run as ERROR"
    )
    statuses = {arn: row["Status"] for arn, row in final.items()}
    assert statuses == {copy_arn: "SUCCESS", later_arn: "ERROR"}, f"the history settled at {sorted(statuses.values())!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
