"""task-execution-history-pages-one-entry-at-a-time."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "task-execution-history-pages-one-entry-at-a-time"
GROUP = "execution-history"
SERVICES = ["datasync"]

_DONE = {"SUCCESS", "ERROR"}
# Each filter selects one source object, so the three runs are distinct executions of one task.
_OBJECTS = {"alpha.txt": b"first object\n" * 30, "beta.txt": b"second object\n" * 20, "gamma.txt": b"third\n" * 9}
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
    name = ctx.unique_name(f"sim2real-dspg-{role}-").lower()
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
    name = ctx.unique_name("sim2real-dspg-access-")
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


def _walk(ds, task_arn: str, size: int) -> list:
    """Every page ListTaskExecutions returns for the task at ``size`` entries a page."""
    pages = []
    token = None
    for _ in range(20):
        request = {"TaskArn": task_arn, "MaxResults": size}
        if token:
            request["NextToken"] = token
        answer = ds.list_task_executions(**request)
        pages.append([row["TaskExecutionArn"] for row in answer["TaskExecutions"]])
        token = answer.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"ListTaskExecutions was still issuing tokens after 20 pages of {size}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTaskExecutions pages a task's three executions one or two at a time through NextToken with
    none repeated or lost; a full page carries a token, so the walk ends on a short or empty page.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ds = ctx.client("datasync")

    source = _bucket(ctx, s3, "src")
    sink = _bucket(ctx, s3, "dst")
    for key, body in _OBJECTS.items():
        s3.put_object(Bucket=source, Key=key, Body=body)
    role_arn = _access_role(ctx, iam, [source, sink])
    src_loc = _s3_location(ctx, ds, source, role_arn)
    dst_loc = _s3_location(ctx, ds, sink, role_arn)
    task_arn = ds.create_task(
        SourceLocationArn=src_loc,
        DestinationLocationArn=dst_loc,
        Name=ctx.unique_name("sim2real-dspg-task-"),
        Options={"LogLevel": "OFF", "VerifyMode": "ONLY_FILES_TRANSFERRED"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TaskArn"]
    ctx.on_cleanup(lambda t=task_arn: ds.delete_task(TaskArn=t))
    assert re.fullmatch(rf"arn:aws[a-z-]*:datasync:{ctx.region}:{ctx.account}:task/task-[0-9a-f]{{17}}", task_arn), (
        f"CreateTask returned an ARN shaped {task_arn!r}"
    )

    started = []
    for key in sorted(_OBJECTS):
        arn = ds.start_task_execution(
            TaskArn=task_arn, Includes=[{"FilterType": "SIMPLE_PATTERN", "Value": f"/{key}"}]
        )["TaskExecutionArn"]
        ctx.on_cleanup(lambda e=arn: _stop_and_settle(ctx, ds, e))
        started.append(arn)
    assert len(set(started)) == 3, f"three starts returned {len(set(started))} distinct execution ARNs"
    for arn in started:
        assert re.fullmatch(re.escape(task_arn) + r"/execution/exec-[0-9a-f]{17}", arn), (
            f"StartTaskExecution returned an ARN shaped {arn!r}"
        )
    # The later two wait in the task's queue behind the first; stopping them keeps the history small.
    for arn in started[1:]:
        ds.cancel_task_execution(TaskExecutionArn=arn)
    final = {arn: _finished(ctx, ds, arn)["Status"] for arn in started}
    assert final == {started[0]: "SUCCESS", started[1]: "ERROR", started[2]: "ERROR"}, (
        f"the executions ended {[final[a] for a in started]!r}, expected SUCCESS then two cancelled ERRORs"
    )

    singles = _walk(ds, task_arn, 1)
    # A full last page still carries a token; the page it leads to is empty and ends the walk.
    assert [len(p) for p in singles] == [1, 1, 1, 0], (
        f"at one entry a page the history came back as pages of {[len(p) for p in singles]!r}"
    )
    flat = [arn for page in singles for arn in page]
    assert sorted(flat) == sorted(started), (
        f"paging one at a time listed {len(set(flat))} distinct of {len(flat)} entries, not the 3 executions started"
    )

    pairs = _walk(ds, task_arn, 2)
    assert [len(p) for p in pairs] == [2, 1], (
        f"at two entries a page the history came back as pages of {[len(p) for p in pairs]!r}"
    )
    paired = [arn for page in pairs for arn in page]
    assert sorted(paired) == sorted(started), (
        f"paging two at a time listed {len(set(paired))} distinct of {len(paired)} entries, not the 3 executions started"
    )

    whole = ds.list_task_executions(TaskArn=task_arn, MaxResults=100)
    listed = {row["TaskExecutionArn"]: row["Status"] for row in whole["TaskExecutions"]}
    assert "NextToken" not in whole, "a page larger than the history still carried a NextToken"
    assert listed == final, f"one full page lists statuses {sorted(listed.values())!r}, expected {sorted(final.values())!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
