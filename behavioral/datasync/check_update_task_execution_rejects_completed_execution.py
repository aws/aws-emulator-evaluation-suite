"""update-task-execution-rejects-completed-execution."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "update-task-execution-rejects-completed-execution"
GROUP = "task-execution"
SERVICES = ["datasync"]

# One S3-to-S3 execution launches, prepares, transfers and verifies within this.
_EXECUTION_BUDGET_S = 600.0
_PAYLOAD = {"north.csv": b"lat,lon\n1,2\n" * 40, "south.csv": b"lat,lon\n3,4\n" * 25}
_ONLY_NORTH = [{"FilterType": "SIMPLE_PATTERN", "Value": "/north*"}]
_ONLY_SOUTH = [{"FilterType": "SIMPLE_PATTERN", "Value": "/south*"}]
_FINISHED = ("SUCCESS", "ERROR")


def _shaped(pattern: str, value: str, what: str) -> str:
    """Return ``value`` once it matches the whole ``pattern``; anything else fails the check."""
    assert re.fullmatch(pattern, value), f"{what} {value!r} is not shaped like {pattern!r}"
    return value


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _make_bucket(ctx, s3, label: str) -> str:
    name = ctx.unique_name(f"sim2real-dsu-{label}-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=name: _wipe_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _wipe_bucket(s3, name: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=name, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=name)


def _transfer_role(ctx, iam, buckets: list) -> str:
    """A role DataSync assumes, scoped to the check's own buckets."""
    name = ctx.unique_name("sim2real-dsu-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "datasync.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=name: _drop_role(iam, r))
    arns = [f"arn:aws:s3:::{b}" for b in buckets] + [f"arn:aws:s3:::{b}/*" for b in buckets]
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "s3:GetBucketLocation",
                    "s3:ListBucket",
                    "s3:ListBucketMultipartUploads",
                    "s3:GetObject",
                    "s3:GetObjectTagging",
                    "s3:PutObject",
                    "s3:PutObjectTagging",
                    "s3:DeleteObject",
                    "s3:AbortMultipartUpload",
                ],
                "Resource": arns,
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="transfer-buckets", PolicyDocument=json.dumps(access))
    return arn


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _bucket_location(ctx, ds, bucket: str, role_arn: str) -> str:
    """CreateLocationS3 tests the role, so a fresh role is retried until IAM has propagated it."""
    pause = 2.0
    for attempt in range(10):
        try:
            arn = ds.create_location_s3(
                S3BucketArn=f"arn:aws:s3:::{bucket}",
                S3Config={"BucketAccessRoleArn": role_arn},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["LocationArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
            continue
        ctx.on_cleanup(lambda a=arn: ds.delete_location(LocationArn=a))
        return _shaped(rf"arn:aws:datasync:{ctx.region}:{ctx.account}:location/loc-[0-9a-f]+", arn, "LocationArn")
    raise AssertionError(f"no S3 location could be created for {bucket!r}")


def _settled(ctx, ds, execution_arn: str) -> dict:
    """Poll DescribeTaskExecution until the execution is SUCCESS or ERROR."""
    left = ctx.time_left()
    limit = _EXECUTION_BUDGET_S if left is None else min(_EXECUTION_BUDGET_S, max(left - 30.0, 10.0))
    end = time.monotonic() + limit
    pause = 2.0
    while True:
        seen = ds.describe_task_execution(TaskExecutionArn=execution_arn)
        if seen["Status"] in _FINISHED:
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"execution still {seen['Status']!r} after {limit:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _start(ctx, ds, task_arn: str, **options) -> str:
    arn = ds.start_task_execution(TaskArn=task_arn, **options)["TaskExecutionArn"]
    ctx.on_cleanup(lambda e=arn: _end_execution(ctx, ds, e))
    return _shaped(re.escape(task_arn) + r"/execution/exec-[0-9a-f]+", arn, "TaskExecutionArn")


def _end_execution(ctx, ds, execution_arn: str) -> None:
    """Stop an execution the body left running and wait for it to finish before its task goes."""
    if ds.describe_task_execution(TaskExecutionArn=execution_arn)["Status"] not in _FINISHED:
        ds.cancel_task_execution(TaskExecutionArn=execution_arn)
    _settled(ctx, ds, execution_arn)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateTaskExecution changes BytesPerSecond on a queued execution alone, the execution keeps the
    value through its run, and once it has completed the same update is refused and changes nothing.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ds = ctx.client("datasync")

    origin = _make_bucket(ctx, s3, "from")
    target = _make_bucket(ctx, s3, "to")
    for key, body in _PAYLOAD.items():
        s3.put_object(Bucket=origin, Key=key, Body=body)
    role_arn = _transfer_role(ctx, iam, [origin, target])
    from_loc = _bucket_location(ctx, ds, origin, role_arn)
    to_loc = _bucket_location(ctx, ds, target, role_arn)
    task_arn = ds.create_task(
        SourceLocationArn=from_loc,
        DestinationLocationArn=to_loc,
        Name=ctx.unique_name("sim2real-dsu-task-"),
        Options={"LogLevel": "OFF"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TaskArn"]
    ctx.on_cleanup(lambda t=task_arn: ds.delete_task(TaskArn=t))
    _shaped(rf"arn:aws:datasync:{ctx.region}:{ctx.account}:task/task-[0-9a-f]+", task_arn, "TaskArn")

    unlimited_arn = _start(ctx, ds, task_arn, Includes=_ONLY_NORTH)
    # Started while the first runs with other filters, it waits in the task's queue.
    capped_arn = _start(ctx, ds, task_arn, Includes=_ONLY_SOUTH)
    assert capped_arn != unlimited_arn, "the queued execution was given the running execution's ARN"
    cap = 4 * 1024 * 1024
    ds.update_task_execution(TaskExecutionArn=capped_arn, Options={"BytesPerSecond": cap})

    capped_now = ds.describe_task_execution(TaskExecutionArn=capped_arn)["Options"]["BytesPerSecond"]
    assert capped_now == cap, f"the queued execution reports BytesPerSecond {capped_now!r}, expected {cap}"

    first = _settled(ctx, ds, unlimited_arn)
    assert first["Status"] == "SUCCESS", f"the first execution ended {first['Status']!r}: {first.get('Result')!r}"
    assert first["Options"]["BytesPerSecond"] == -1, (
        f"updating the queued execution changed the first one to {first['Options']['BytesPerSecond']!r}"
    )
    second = _settled(ctx, ds, capped_arn)
    assert second["Status"] == "SUCCESS", f"the capped execution ended {second['Status']!r}: {second.get('Result')!r}"
    assert second["Options"]["BytesPerSecond"] == cap, (
        f"the capped execution finished with BytesPerSecond {second['Options']['BytesPerSecond']!r}"
    )
    task_cap = ds.describe_task(TaskArn=task_arn)["Options"]["BytesPerSecond"]
    assert task_cap == -1, f"updating one execution changed the task's own BytesPerSecond to {task_cap!r}"

    got = _refusal(lambda: ds.update_task_execution(TaskExecutionArn=capped_arn, Options={"BytesPerSecond": 2 * cap}))
    assert got == (
        "InvalidRequestException",
        "Invalid parameter: When dynamically updating syncOptions, one cannot specify a task that's already completed.",
    ), f"updating a completed execution answered {got!r}"
    kept = ds.describe_task_execution(TaskExecutionArn=capped_arn)["Options"]["BytesPerSecond"]
    assert kept == cap, f"the refused update still changed BytesPerSecond to {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
