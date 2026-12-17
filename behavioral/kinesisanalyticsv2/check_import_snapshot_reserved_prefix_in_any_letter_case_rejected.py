"""import-snapshot-reserved-prefix-in-any-letter-case-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-snapshot-reserved-prefix-in-any-letter-case-rejected"
GROUP = "enhanced-snapshots"
SERVICES = ["kinesisanalyticsv2"]

_TAG = [{"Key": "sim2real", "Value": "import-reserved-prefix"}]
_SOURCE = "state/run-1/"
_NO_SAVEPOINT = (
    "The specified S3 path does not contain a valid flink savepoint. "
    "Please provide the S3 path to a valid flink savepoint directory"
)
_RESERVED = (
    "SYSTEMSNAPSHOT prefix is not allowed to be used as snapshot name for ImportSnapshot "
    "operation. please retry with a different name."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _drop_snapshot(kda, name: str) -> None:
    """Delete snapshot ``name`` if a wrongly accepted import made it, once it leaves CREATING."""
    deadline = time.monotonic() + 45
    while True:
        info = kda.describe_snapshot(SnapshotName=name)["SnapshotInfoDetails"]
        if info["SnapshotStatus"] in ("READY", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"snapshot {name!r} still {info['SnapshotStatus']!r} after 45s")
        time.sleep(2)
    kda.delete_snapshot(SnapshotName=name,
                        SnapshotCreationTimestamp=info["SnapshotCreationTimestamp"])


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ImportSnapshot refuses a name starting with SYSTEMSNAPSHOT in any letter case, before it reads
    the source, while a name holding the word later is checked against the source instead.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    kda = ctx.client("kinesisanalyticsv2")
    bucket = ctx.unique_name("sim2real-behav-kdaimp-").lower()
    role = ctx.unique_name("sim2real-behav-kdaimp-role-")
    suffix = ctx.unique_name("x-")[2:]

    create = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    s3.put_object(Bucket=bucket, Key=f"{_SOURCE}chk-1/part-0", Body=b"operator state bytes",
                  ChecksumAlgorithm="CRC64NVME")

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }]}),
        Tags=_TAG,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of an unexpected form: {role_arn!r}")
    partition = role_arn.split(":")[1]
    iam.put_role_policy(RoleName=role, PolicyName="source-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectAttributes"],
             "Resource": f"arn:{partition}:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
             "Resource": f"arn:{partition}:s3:::{bucket}"},
        ],
    }))

    source = {
        "SourceType": "S3",
        "ImportRoleArn": role_arn,
        "SourceS3PrefixLocation": {"BucketARN": f"arn:{partition}:s3:::{bucket}",
                                   "KeyPrefix": _SOURCE},
    }
    neighbour = f"keep-SYSTEMSNAPSHOT-{suffix}"
    reserved = (f"SYSTEMSNAPSHOT-{suffix}", f"SystemSnapshot-{suffix}",
                f"sYsTeMsNaPsHoT-{suffix}", f"systemsnapshot-{suffix}")
    for name in (neighbour, *reserved):
        ctx.on_cleanup(_teardown(lambda n=name: _drop_snapshot(kda, n),
                                 "ResourceNotFoundException"))

    # The neighbour passes the name rules and is refused for its source, which holds no
    # savepoint; a role created moments ago is retried while the service cannot use it yet.
    got = ("", "")
    for attempt in range(8):
        got = _refusal(lambda: kda.import_snapshot(
            SnapshotName=neighbour, ImportSourceConfiguration=source))
        if "assume" not in got[1] and "Cannot access the import source" not in got[1]:
            break
        time.sleep(min(2.0 * 2 ** attempt, 20.0))
    assert got == ("InvalidArgumentException", _NO_SAVEPOINT), (
        f"ImportSnapshot named {neighbour!r} answered {got!r}")

    for name in reserved:
        got = _refusal(lambda n=name: kda.import_snapshot(
            SnapshotName=n, ImportSourceConfiguration=source))
        assert got == ("InvalidArgumentException", _RESERVED), (
            f"ImportSnapshot named {name!r} answered {got!r}")
        got = _refusal(lambda n=name: kda.describe_snapshot(SnapshotName=n))
        assert got == (
            "ResourceNotFoundException",
            f"Snapshot '{name}' does not exist for account '{ctx.account}'",
        ), f"DescribeSnapshot after the refused import of {name!r} answered {got!r}"

    keys = sorted(o["Key"] for o in s3.list_objects_v2(Bucket=bucket)["Contents"])
    assert keys == [f"{_SOURCE}chk-1/part-0"], f"the source bucket now holds {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
