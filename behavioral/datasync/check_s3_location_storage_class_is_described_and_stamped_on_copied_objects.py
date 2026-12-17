"""s3-location-storage-class-is-described-and-stamped-on-copied-objects."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-location-storage-class-is-described-and-stamped-on-copied-objects"
GROUP = "locations"
SERVICES = ["datasync"]

# S3 Standard-IA bills at least 128 KB per object, so DataSync keeps smaller objects in STANDARD.
_IA_FLOOR = 128 * 1024
_PAYLOAD = {
    "inbound/small.dat": b"s" * 2048,
    "inbound/nested/large.dat": b"L" * (_IA_FLOOR + 32 * 1024),
}


def _budget(ctx, cap_s: float) -> float:
    """A poll deadline under the runner's remaining time, never below a few seconds."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 60.0))


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _make_bucket(ctx, s3, stem: str) -> str:
    name = ctx.unique_name(stem).lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=name: _drain_and_drop(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _drain_and_drop(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _transfer_role(ctx, iam, partition: str, buckets: list) -> str:
    name = ctx.unique_name("sim2real-dsclass-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "datasync.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    bucket_arns = [f"arn:{partition}:s3:::{b}" for b in buckets]
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:ListBucketMultipartUploads"],
             "Resource": bucket_arns},
            {"Effect": "Allow",
             "Action": ["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:GetObject",
                        "s3:GetObjectTagging", "s3:ListMultipartUploadParts", "s3:PutObject",
                        "s3:PutObjectTagging"],
             "Resource": [f"{a}/*" for a in bucket_arns]},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-access"),
                            "NoSuchEntity"))
    return arn


def _s3_location(ctx, ds, bucket_arn: str, role_arn: str, **extra) -> str:
    """CreateLocationS3 tests the bucket as the role; a new role is refused until IAM propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            arn = ds.create_location_s3(S3BucketArn=bucket_arn, S3Config={"BucketAccessRoleArn": role_arn},
                                        Tags=[{"Key": "sim2real", "Value": CHECK}], **extra)["LocationArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
            continue
        ctx.on_cleanup(_gone_ok(lambda a=arn: ds.delete_location(LocationArn=a), "InvalidRequestException"))
        return arn
    raise AssertionError("CreateLocationS3 was never attempted")


def _settle(read, done, cap_s: float, what: str):
    deadline = time.monotonic() + cap_s
    seen = read()
    while not done(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {cap_s:.0f}s; last read {seen!r}")
        time.sleep(2)
        seen = read()
    return seen


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A destination S3 location reads back the storage class, role and prefix it was created with; an
    execution writes each copied object of 128 KB or more in that class and a smaller one in STANDARD.

    Reference: https://docs.aws.amazon.com/datasync/latest/userguide/create-s3-location.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ds = ctx.client("datasync")

    source = _make_bucket(ctx, s3, "sim2real-dsclass-src-")
    dest = _make_bucket(ctx, s3, "sim2real-dsclass-dst-")
    for key, body in _PAYLOAD.items():
        s3.put_object(Bucket=source, Key=key, Body=body)

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    role_arn = _transfer_role(ctx, iam, partition, [source, dest])
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/sim2real-dsclass-.+", role_arn), (
        f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"
    )

    src_loc = _s3_location(ctx, ds, f"arn:{partition}:s3:::{source}", role_arn, Subdirectory="/inbound/")
    dst_loc = _s3_location(ctx, ds, f"arn:{partition}:s3:::{dest}", role_arn,
                           Subdirectory="/archive/", S3StorageClass="STANDARD_IA")
    loc_shape = rf"arn:{partition}:datasync:{re.escape(ctx.region)}:{ctx.account}:location/loc-[0-9a-z]{{17}}"
    for arn in (src_loc, dst_loc):
        assert re.fullmatch(loc_shape, arn), f"CreateLocationS3 returned {arn!r}, not a location ARN"
    assert src_loc != dst_loc, "two CreateLocationS3 calls returned the same LocationArn"

    dst_desc = ds.describe_location_s3(LocationArn=dst_loc)
    assert dst_desc["LocationArn"] == dst_loc, f"described {dst_desc['LocationArn']!r}, asked for {dst_loc!r}"
    assert dst_desc.get("S3StorageClass") == "STANDARD_IA", (
        f"destination location describes S3StorageClass {dst_desc.get('S3StorageClass')!r}, created STANDARD_IA"
    )
    assert dst_desc["S3Config"] == {"BucketAccessRoleArn": role_arn}, (
        f"destination S3Config is {dst_desc['S3Config']!r}, expected only the role it was created with"
    )
    assert dst_desc["LocationUri"] == f"s3://{dest}/archive/", (
        f"destination LocationUri is {dst_desc['LocationUri']!r}, expected the bucket and /archive/ prefix"
    )
    assert "AgentArns" not in dst_desc, f"an agentless location describes AgentArns {dst_desc['AgentArns']!r}"

    src_desc = ds.describe_location_s3(LocationArn=src_loc)
    assert src_desc.get("S3StorageClass") == "STANDARD", (
        f"a location created without a storage class describes {src_desc.get('S3StorageClass')!r}, not STANDARD"
    )
    assert src_desc["LocationUri"] == f"s3://{source}/inbound/", (
        f"source LocationUri is {src_desc['LocationUri']!r}, expected the bucket and /inbound/ prefix"
    )

    task = ds.create_task(SourceLocationArn=src_loc, DestinationLocationArn=dst_loc,
                          Name=ctx.unique_name("sim2real-dsclass-task-"),
                          Options={"VerifyMode": "ONLY_FILES_TRANSFERRED", "LogLevel": "OFF"},
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["TaskArn"]
    ctx.on_cleanup(_gone_ok(lambda: ds.delete_task(TaskArn=task), "InvalidRequestException"))
    ready = _settle(lambda: ds.describe_task(TaskArn=task), lambda d: d["Status"] not in ("CREATING",),
                    _budget(ctx, 180.0), "task status")
    assert ready["Status"] == "AVAILABLE", (
        f"task settled at {ready['Status']!r} ({ready.get('ErrorCode')!r}: {ready.get('ErrorDetail')!r})"
    )

    run_arn = ds.start_task_execution(TaskArn=task)["TaskExecutionArn"]
    assert run_arn.startswith(f"{task}/execution/exec-"), f"StartTaskExecution returned {run_arn!r}"
    final = _settle(lambda: ds.describe_task_execution(TaskExecutionArn=run_arn),
                    lambda d: d["Status"] in ("SUCCESS", "ERROR"), _budget(ctx, 900.0), "execution status")
    assert final["Status"] == "SUCCESS", (
        f"execution ended {final['Status']!r} with result {json.dumps(final.get('Result', {}), default=str)}"
    )
    assert final["FilesTransferred"] == len(_PAYLOAD), (
        f"FilesTransferred is {final['FilesTransferred']!r}, the source prefix holds {len(_PAYLOAD)} objects"
    )

    for key, body in _PAYLOAD.items():
        landed = "archive/" + key[len("inbound/"):]
        head = s3.head_object(Bucket=dest, Key=landed)
        # HeadObject omits StorageClass for STANDARD.
        want = "STANDARD_IA" if len(body) >= _IA_FLOOR else None
        assert head.get("StorageClass") == want, (
            f"copied object {landed!r} of {len(body)} bytes is in storage class {head.get('StorageClass')!r}, "
            f"expected {want or 'STANDARD'} under a STANDARD_IA location"
        )
        got = s3.get_object(Bucket=dest, Key=landed)["Body"].read()
        assert got == body, f"copied object {landed!r} holds {len(got)} bytes, the source held {len(body)}"
        origin = s3.head_object(Bucket=source, Key=key)
        assert origin.get("StorageClass") is None, (
            f"source object {key!r} moved to storage class {origin.get('StorageClass')!r}; a copy must not change it"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
