"""import-snapshot-from-a-prefix-without-savepoint-metadata-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-snapshot-from-a-prefix-without-savepoint-metadata-rejected"
GROUP = "enhanced-snapshots"
SERVICES = ["kinesisanalyticsv2"]

_TAG = [{"Key": "sim2real", "Value": "import-without-metadata"}]
_PREFIX = "savepoints/partial/"
_MISSING_METADATA = (
    "The specified S3 path does not contain a valid flink savepoint. "
    "Please provide the S3 path to a valid flink savepoint directory"
)
# Templates with the run's snapshot name and the caller's account masked.
_NOT_FOUND = re.compile(r"Snapshot '[^']+' does not exist for account '\d{12}'")
_NO_OPERATIONS = re.compile(r"Snapshot '[^']+' does not exist\.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ImportSnapshot of a readable prefix that holds no savepoint _metadata is refused at once,
    creates no snapshot under the name and leaves the source objects as they were.

    Reference: https://docs.aws.amazon.com/managed-flink/latest/java/snapshots-import-export.html
    """
    kda = ctx.client("kinesisanalyticsv2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    account, region = ctx.account, ctx.region

    bucket = ctx.unique_name("sim2real-behav-kdaimp-")
    role = ctx.unique_name("sim2real-behav-kdaimp-role-")
    name = ctx.unique_name("sim2real-behav-kdaimp-snap-")
    bucket_arn = f"arn:aws:s3:::{bucket}"

    create = {"Bucket": bucket}
    if region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    part = f"{_PREFIX}chk-1/state-part"
    s3.put_object(Bucket=bucket, Key=part, Body=b"operator state bytes", ChecksumAlgorithm="CRC64NVME")

    on_account = {"StringEquals": {"aws:ResourceAccount": account}}
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": account}},
            }],
        }),
        Tags=_TAG,
    )
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-savepoints", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectAttributes"],
             "Resource": f"{bucket_arn}/{_PREFIX}*", "Condition": on_account},
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
             "Resource": bucket_arn, "Condition": on_account},
        ],
    }))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]
    before = s3.head_object(Bucket=bucket, Key=part, ChecksumMode="ENABLED")

    request = dict(
        SnapshotName=name,
        ImportSourceConfiguration={
            "SourceType": "S3",
            "ImportRoleArn": role_arn,
            "SourceS3PrefixLocation": {"BucketARN": bucket_arn, "KeyPrefix": _PREFIX},
        },
        Tags=_TAG,
    )
    # A role or policy created moments ago may not be in effect yet; that refusal names the role
    # or access to the source rather than the missing savepoint, so it is retried a few times.
    got = None
    for attempt in range(8):
        got = _error(lambda: kda.import_snapshot(**request))
        if "assume" not in got[1] and "Cannot access the import source" not in got[1]:
            break
        time.sleep(min(2 ** attempt, 20))
    # Registered in case the import was accepted after all, so no snapshot outlives the check.
    ctx.on_cleanup(_teardown(
        lambda: kda.delete_snapshot(
            SnapshotName=name,
            SnapshotCreationTimestamp=kda.describe_snapshot(SnapshotName=name)[
                "SnapshotInfoDetails"]["SnapshotCreationTimestamp"],
        ),
        "ResourceNotFoundException",
    ))
    assert got == ("InvalidArgumentException", _MISSING_METADATA), (
        f"ImportSnapshot of a prefix without _metadata answered {got!r}"
    )

    absent = _error(lambda: kda.describe_snapshot(SnapshotName=name))
    assert absent[0] == "ResourceNotFoundException" and _NOT_FOUND.fullmatch(absent[1]), (
        f"DescribeSnapshot after the refused import answered {absent!r}"
    )
    no_ops = _error(lambda: kda.list_snapshot_operations(SnapshotName=name))
    assert no_ops[0] == "ResourceNotFoundException" and _NO_OPERATIONS.fullmatch(no_ops[1]), (
        f"ListSnapshotOperations after the refused import answered {no_ops!r}"
    )
    imported = {
        s["SnapshotName"]
        for page in kda.get_paginator("list_snapshots").paginate(
            SnapshotInitiatorOperation="ImportSnapshot")
        for s in page["SnapshotInfoList"]
    }
    assert name not in imported, f"the refused import {name!r} lists as an imported snapshot"

    after = s3.head_object(Bucket=bucket, Key=part, ChecksumMode="ENABLED")
    assert (after["ETag"], after["ChecksumCRC64NVME"]) == (before["ETag"], before["ChecksumCRC64NVME"]), (
        f"the source object changed under the refused import: {before!r} -> {after!r}"
    )
    keys = sorted(
        o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for o in page.get("Contents", [])
    )
    assert keys == [part], f"the bucket holds {keys!r} after the refused import, expected only {part!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
