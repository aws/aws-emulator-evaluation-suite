"""glacier-destination-location-lands-objects-archived."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "glacier-destination-location-lands-objects-archived"
GROUP = "data-transfer"
SERVICES = ["datasync"]

_PAYLOAD = {"docs/small.csv": b"id,value\n1,alpha\n", "docs/large.bin": bytes(range(256)) * 1024}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Through an S3 location with storage class GLACIER, a 256 KiB object lands archived and unreadable
    until restored, while an object below the minimum charge size lands in S3 Standard and reads back.

    Reference: https://docs.aws.amazon.com/datasync/latest/userguide/create-s3-location.html
    Reference: https://aws.amazon.com/datasync/faqs/
    """
    ds = ctx.client("datasync")
    s3 = ctx.client("s3")

    source_bucket = _bucket(ctx, "sim2real-dsa-src-")
    dest_bucket = _bucket(ctx, "sim2real-dsa-dst-")
    for key, body in _PAYLOAD.items():
        s3.put_object(Bucket=source_bucket, Key=key, Body=body)
    role_arn = _role(ctx, [source_bucket, dest_bucket])
    source = _location(ctx, source_bucket, role_arn, {})
    archive = _location(ctx, dest_bucket, role_arn, {"S3StorageClass": "GLACIER"})

    stored_as = ds.describe_location_s3(LocationArn=archive)["S3StorageClass"]
    assert stored_as == "GLACIER", f"the destination location reads storage class {stored_as!r}, expected GLACIER"

    task = _task(ctx, source, archive)
    execution = _execute(ctx, task)
    assert execution["Status"] == "SUCCESS", (
        f"the transfer into GLACIER ended {execution['Status']!r}: {json.dumps(execution.get('Result'), default=str)}"
    )
    want_bytes = sum(len(v) for v in _PAYLOAD.values())
    moved = (execution["FilesTransferred"], execution["BytesTransferred"])
    assert moved == (len(_PAYLOAD), want_bytes), (
        f"the execution reports (files, bytes) {moved!r}, expected {(len(_PAYLOAD), want_bytes)!r}"
    )

    small, large = "docs/small.csv", "docs/large.bin"
    small_head = s3.head_object(Bucket=dest_bucket, Key=small)
    small_shape = (small_head["ContentLength"], small_head.get("StorageClass", "STANDARD"))
    assert small_shape == (len(_PAYLOAD[small]), "STANDARD"), (
        f"the object below the minimum charge size landed as (size, class) {small_shape!r}"
    )
    small_read = s3.get_object(Bucket=dest_bucket, Key=small)["Body"].read()
    assert small_read == _PAYLOAD[small], f"the small object reads {small_read!r} at the destination"

    large_head = s3.head_object(Bucket=dest_bucket, Key=large)
    large_shape = (large_head["ContentLength"], large_head.get("StorageClass", "STANDARD"))
    assert large_shape == (len(_PAYLOAD[large]), "GLACIER"), (
        f"the 256 KiB object landed as (size, class) {large_shape!r}, expected {(len(_PAYLOAD[large]), 'GLACIER')!r}"
    )
    origin_class = s3.head_object(Bucket=source_bucket, Key=large).get("StorageClass", "STANDARD")
    assert origin_class == "STANDARD", f"the source copy changed storage class to {origin_class!r}"

    # An archived object's content is not readable until it is restored.
    try:
        got = s3.get_object(Bucket=dest_bucket, Key=large)
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"reading the archived object returned {got['ContentLength']!r} bytes")
    assert refused == ("InvalidObjectState", "The operation is not valid for the object's storage class"), (
        f"reading the archived object was refused with {refused!r}"
    )


def _bucket(ctx, prefix: str) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name(prefix)
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=name: _drop_bucket(ctx, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": name}]})
    return name


def _drop_bucket(ctx, bucket: str) -> None:
    s3 = ctx.client("s3")
    try:
        pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        keys = [o["Key"] for p in pages for o in p.get("Contents", [])]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    if keys:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in keys]})
    _teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")()


def _role(ctx, buckets: list) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dsa-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "datasync.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": name}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    arns = [f"arn:aws:s3:::{b}" for b in buckets]
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:ListBucketMultipartUploads"], "Resource": arns},
            {
                "Effect": "Allow",
                "Action": [
                    "s3:GetObject",
                    "s3:GetObjectTagging",
                    "s3:PutObject",
                    "s3:PutObjectTagging",
                    "s3:DeleteObject",
                    "s3:AbortMultipartUpload",
                    "s3:ListMultipartUploadParts",
                ],
                "Resource": [f"{a}/*" for a in arns],
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="archive-io", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="archive-io"), "NoSuchEntity"))
    return arn


def _location(ctx, bucket: str, role_arn: str, extra: dict) -> str:
    """CreateLocationS3 tests access as the new role, which IAM takes a few seconds to honour."""
    ds = ctx.client("datasync")
    last = None
    for attempt in range(10):
        try:
            arn = ds.create_location_s3(
                S3BucketArn=f"arn:aws:s3:::{bucket}",
                S3Config={"BucketAccessRoleArn": role_arn},
                Tags=[{"Key": "sim2real", "Value": bucket}],
                **extra,
            )["LocationArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise
            last = exc
            time.sleep(min(2 * 2**attempt, 20))
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: ds.delete_location(LocationArn=a), "InvalidRequestException"))
        _assert_arn(ctx, arn, r"location/loc-[0-9a-f]{17}", "S3 location")
        return arn
    raise AssertionError(f"CreateLocationS3 kept refusing the new role: {last!r}")


def _task(ctx, source: str, dest: str) -> str:
    ds = ctx.client("datasync")
    name = ctx.unique_name("sim2real-dsa-task-")
    arn = ds.create_task(
        SourceLocationArn=source,
        DestinationLocationArn=dest,
        Name=name,
        TaskMode="BASIC",
        Options={"VerifyMode": "ONLY_FILES_TRANSFERRED", "LogLevel": "OFF"},
        Tags=[{"Key": "sim2real", "Value": name}],
    )["TaskArn"]
    ctx.on_cleanup(_teardown(lambda: ds.delete_task(TaskArn=arn), "InvalidRequestException"))
    _assert_arn(ctx, arn, r"task/task-[0-9a-f]{17}", "task")
    deadline = time.monotonic() + 120
    status = ds.describe_task(TaskArn=arn)["Status"]
    while status == "CREATING" and time.monotonic() < deadline:
        time.sleep(2)
        status = ds.describe_task(TaskArn=arn)["Status"]
    assert status == "AVAILABLE", f"the new task settled at {status!r}, expected AVAILABLE"
    return arn


def _execute(ctx, task_arn: str) -> dict:
    ds = ctx.client("datasync")
    exec_arn = ds.start_task_execution(TaskArn=task_arn)["TaskExecutionArn"]
    _assert_arn(ctx, exec_arn, re.escape(task_arn.split(":", 5)[5]) + r"/execution/exec-[0-9a-f]{17}", "execution")
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(60.0, left - 120.0)
    pause = 2.0
    while True:
        seen = ds.describe_task_execution(TaskExecutionArn=exec_arn)
        if seen["Status"] in ("SUCCESS", "ERROR"):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution never ended; last status {seen['Status']!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _assert_arn(ctx, arn: str, tail: str, what: str) -> None:
    """DataSync ARNs name the Region and account they live in, then the resource path and id."""
    form = rf"arn:aws:datasync:{re.escape(ctx.region)}:{re.escape(ctx.account)}:{tail}"
    assert re.fullmatch(form, arn), f"the {what} ARN {arn!r} does not match {form}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
