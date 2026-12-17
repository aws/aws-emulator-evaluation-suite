"""new-s3-task-accepts-execution-without-waiting."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-s3-task-accepts-execution-without-waiting"
GROUP = "task-lifecycle"
SERVICES = ["datasync"]

_TASK_ARN = re.compile(r"^arn:aws[a-z-]*:datasync:[a-z0-9-]+:\d{12}:task/task-[0-9a-f]{17}$")
_EXEC_ARN = re.compile(
    r"^arn:aws[a-z-]*:datasync:[a-z0-9-]+:\d{12}:task/task-[0-9a-f]{17}/execution/exec-[0-9a-f]{17}$"
)
_LOC_ARN = re.compile(r"^arn:aws[a-z-]*:datasync:[a-z0-9-]+:\d{12}:location/loc-[0-9a-z]{17}$")
_PAYLOAD_KEY = "inbox/ledger.csv"
_PAYLOAD = b"id,amount\n1,40\n2,17\n3,99\n"


def _gone(fn, *codes: str):
    """A cleanup running ``fn``; only the listed not-found codes count as already deleted."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _left(ctx, floor: float, cap: float) -> float:
    return max(floor, min(cap, (ctx.time_left() or 900.0) - 60.0))


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A task joining two S3 locations, read back at once, is CREATING or AVAILABLE and takes a
    StartTaskExecution with no wait; that execution reaches SUCCESS and lands the object."""
    s3 = ctx.client("s3")
    ds = ctx.client("datasync")

    src = _bucket(ctx, s3, "sim2real-dsimm-src-")
    dst = _bucket(ctx, s3, "sim2real-dsimm-dst-")
    s3.put_object(Bucket=src, Key=_PAYLOAD_KEY, Body=_PAYLOAD)

    role_arn = _access_role(ctx, [src, dst])
    src_loc = _s3_location(ctx, ds, src, role_arn)
    dst_loc = _s3_location(ctx, ds, dst, role_arn)

    name = ctx.unique_name("sim2real-dsimm-task-")
    task_arn = ds.create_task(
        SourceLocationArn=src_loc,
        DestinationLocationArn=dst_loc,
        Name=name,
        Options={"LogLevel": "OFF", "VerifyMode": "ONLY_FILES_TRANSFERRED"},
        Tags=[{"Key": "sim2real", "Value": name}],
    )["TaskArn"]
    ctx.on_cleanup(_gone(lambda t=task_arn: ds.delete_task(TaskArn=t), "InvalidRequestException"))
    assert _TASK_ARN.match(task_arn), f"CreateTask returned TaskArn {task_arn!r}, not a task ARN"

    first = ds.describe_task(TaskArn=task_arn)
    first_status = first["Status"]
    assert first_status in ("CREATING", "AVAILABLE"), (
        f"DescribeTask right after CreateTask read Status {first_status!r}"
    )

    started = ds.start_task_execution(TaskArn=task_arn)
    exec_arn = started["TaskExecutionArn"]
    ctx.on_cleanup(lambda e=exec_arn: _settle_execution(ds, e))
    assert _EXEC_ARN.match(exec_arn), f"StartTaskExecution returned {exec_arn!r}, not an execution ARN"
    assert exec_arn.startswith(task_arn + "/execution/"), (
        f"execution ARN {exec_arn!r} does not sit under the task it started"
    )

    final = _execution_end(ctx, ds, exec_arn)
    assert final["Status"] == "SUCCESS", (
        f"execution ended {final['Status']!r}: {json.dumps(final.get('Result', {}), default=str)}"
    )
    assert final["FilesTransferred"] == 1, f"FilesTransferred was {final['FilesTransferred']!r}, expected 1"
    assert final["BytesTransferred"] == len(_PAYLOAD), (
        f"BytesTransferred was {final['BytesTransferred']!r}, expected {len(_PAYLOAD)}"
    )

    body = _read_landed(ctx, s3, dst)
    assert body == _PAYLOAD, f"destination object holds {body!r}, expected {_PAYLOAD!r}"

    settled = _task_settles(ctx, ds, task_arn)
    assert settled == "AVAILABLE", f"after its execution ended the task reads {settled!r}, expected AVAILABLE"
    runs = [
        e["TaskExecutionArn"]
        for page in ds.get_paginator("list_task_executions").paginate(TaskArn=task_arn)
        for e in page["TaskExecutions"]
    ]
    assert runs == [exec_arn], f"ListTaskExecutions for the task returned {runs!r}, expected only {exec_arn!r}"


def _bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    # S3 refuses an explicit LocationConstraint naming us-east-1, its default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": name}]})
    return name


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _access_role(ctx, buckets: list) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dsimm-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "datasync.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": role}])["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r))
    arns = [f"arn:aws:s3:::{b}" for b in buckets] + [f"arn:aws:s3:::{b}/*" for b in buckets]
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:ListBucketMultipartUploads",
                       "s3:GetObject", "s3:GetObjectTagging", "s3:PutObject", "s3:PutObjectTagging",
                       "s3:DeleteObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"],
            "Resource": arns,
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    return arn


def _drop_role(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName="bucket-access")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _s3_location(ctx, ds, bucket: str, role_arn: str) -> str:
    """CreateLocationS3 tests access as the role, which is refused until the new role propagates."""
    last = None
    for attempt in range(10):
        try:
            arn = ds.create_location_s3(
                S3BucketArn=f"arn:aws:s3:::{bucket}",
                Subdirectory="/",
                S3Config={"BucketAccessRoleArn": role_arn},
                Tags=[{"Key": "sim2real", "Value": bucket}],
            )["LocationArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise
            last = exc.response["Error"].get("Message")
            time.sleep(min(2.0 * (attempt + 1), 20.0))
            continue
        ctx.on_cleanup(_gone(lambda a=arn: ds.delete_location(LocationArn=a), "InvalidRequestException"))
        assert _LOC_ARN.match(arn), f"CreateLocationS3 returned {arn!r}, not a location ARN"
        return arn
    raise AssertionError(f"CreateLocationS3 for the new role kept being refused: {last!r}")


def _execution_end(ctx, ds, exec_arn: str) -> dict:
    deadline = time.monotonic() + _left(ctx, 60.0, 900.0)
    while True:
        got = ds.describe_task_execution(TaskExecutionArn=exec_arn)
        if got["Status"] in ("SUCCESS", "ERROR"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {got['Status']!r} when the wait ran out")
        time.sleep(2.0)


def _task_settles(ctx, ds, task_arn: str) -> str:
    """The task's status once it no longer reads RUNNING after its execution ended."""
    deadline = time.monotonic() + _left(ctx, 20.0, 60.0)
    while True:
        status = ds.describe_task(TaskArn=task_arn)["Status"]
        if status != "RUNNING" or time.monotonic() > deadline:
            return status
        time.sleep(1.0)


def _settle_execution(ds, exec_arn: str) -> None:
    """Cancel a still-running execution and wait for it to end, so its task and locations delete clean."""
    got = ds.describe_task_execution(TaskExecutionArn=exec_arn)
    if got["Status"] in ("SUCCESS", "ERROR"):
        return
    ds.cancel_task_execution(TaskExecutionArn=exec_arn)
    deadline = time.monotonic() + 45.0
    while True:
        if ds.describe_task_execution(TaskExecutionArn=exec_arn)["Status"] in ("SUCCESS", "ERROR"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"execution {exec_arn} did not end after CancelTaskExecution")
        time.sleep(2.0)


def _read_landed(ctx, s3, bucket: str) -> bytes:
    deadline = time.monotonic() + _left(ctx, 20.0, 60.0)
    while True:
        try:
            return s3.get_object(Bucket=bucket, Key=_PAYLOAD_KEY)["Body"].read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchKey" or time.monotonic() > deadline:
                raise
        time.sleep(1.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
