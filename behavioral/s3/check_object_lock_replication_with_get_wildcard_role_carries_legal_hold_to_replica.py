"""object-lock-replication-with-get-wildcard-role-carries-legal-hold-to-replica."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-lock-replication-with-get-wildcard-role-carries-legal-hold-to-replica"
GROUP = "replication"
SERVICES = ["s3", "iam"]

# Live replication without S3 RTC carries no time bound; 15 minutes is the RTC target.
_REPLICATION_BUDGET_S = 900

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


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


def _wait_left(ctx, cap_s: float) -> float:
    """A wait bound: ``cap_s`` within the time left less a margin, never below a floor."""
    left = ctx.time_left()
    return max(20.0, min(cap_s, (left if left is not None else cap_s) - 45.0))


def _settled(ctx, s3, bucket: str) -> None:
    """Wait until no source version still reads PENDING, so nothing lands after the delete."""
    deadline = time.monotonic() + _wait_left(ctx, 240.0)
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []):
            while True:
                head = s3.head_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
                if head.get("ReplicationStatus") != "PENDING":
                    break
                if time.monotonic() > deadline:
                    raise AssertionError(f"{v['Key']!r} still PENDING replication at cleanup")
                time.sleep(2)


def _release_and_delete(s3, bucket: str) -> None:
    """Lift every legal hold, delete every version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []):
            head = s3.head_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
            if head.get("ObjectLockLegalHoldStatus") == "ON":
                s3.put_object_legal_hold(
                    Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"], LegalHold={"Status": "OFF"}
                )
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        for m in page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=m["Key"], VersionId=m["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _lock_bucket(ctx, s3, name: str) -> None:
    params = {"Bucket": name, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=name: _release_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _role(ctx, iam, source: str, dest: str) -> str:
    """A replication role whose only read grant on the source is one s3:Get* statement."""
    name = ctx.unique_name("sim2real-olrep-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:Get*", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{source}", f"arn:aws:s3:::{source}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
                "Resource": f"arn:aws:s3:::{dest}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="replicate", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="replicate"), "NoSuchEntity")
    )
    return arn


def _put_replication(ctx, s3, source: str, config: dict) -> None:
    """PutBucketReplication, retried only while a new role still reads as invalid."""
    deadline = time.monotonic() + _wait_left(ctx, 90.0)
    delay = 1.0
    for _ in range(10):
        try:
            s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=config)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequest" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=config)


def _replicated(ctx, s3, bucket: str, key: str) -> dict:
    """HeadObject on the source until replication of ``key`` reads COMPLETED; raises at the deadline."""
    deadline = time.monotonic() + _wait_left(ctx, _REPLICATION_BUDGET_S)
    while True:
        head = s3.head_object(Bucket=bucket, Key=key)
        if head.get("ReplicationStatus") == "COMPLETED":
            return head
        if time.monotonic() > deadline:
            raise AssertionError(f"{key!r} replication status still {head.get('ReplicationStatus')!r}")
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Between Object Lock buckets, a replication role granted s3:Get* on the source replicates a
    legal-held object: the replica keeps its version id, bytes and an ON legal hold, and an object
    without a hold replicates with none.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = ctx.unique_name("sim2real-olrep-src-")
    dest = ctx.unique_name("sim2real-olrep-dst-")
    # The role is registered first so it is deleted only after both buckets are gone.
    role_arn = _role(ctx, iam, source, dest)
    _lock_bucket(ctx, s3, dest)
    _lock_bucket(ctx, s3, source)

    _put_replication(
        ctx,
        s3,
        source,
        {
            "Role": role_arn,
            "Rules": [
                {
                    "ID": "all",
                    "Priority": 1,
                    "Status": "Enabled",
                    "Filter": {},
                    "DeleteMarkerReplication": {"Status": "Disabled"},
                    "Destination": {"Bucket": f"arn:aws:s3:::{dest}"},
                }
            ],
        },
    )
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket_replication(Bucket=source), "NoSuchBucket"))
    ctx.on_cleanup(lambda: _settled(ctx, s3, source))

    held = s3.put_object(
        Bucket=source, Key="held.txt", Body=b"held record\n", ObjectLockLegalHoldStatus="ON"
    )
    free = s3.put_object(Bucket=source, Key="free.txt", Body=b"free record\n")

    for key, put in (("held.txt", held), ("free.txt", free)):
        _replicated(ctx, s3, source, key)
        replica = s3.head_object(Bucket=dest, Key=key)
        assert replica.get("ReplicationStatus") == "REPLICA", (
            f"destination {key!r} reads ReplicationStatus {replica.get('ReplicationStatus')!r}"
        )
        assert replica["VersionId"] == put["VersionId"], (
            f"destination {key!r} has a version id other than the source's"
        )

    hold = s3.get_object_legal_hold(Bucket=dest, Key="held.txt")["LegalHold"]["Status"]
    assert hold == "ON", f"the replica's legal hold is {hold!r}, expected ON as on the source"
    body = s3.get_object(Bucket=dest, Key="held.txt")["Body"].read()
    assert body == b"held record\n", f"the replica holds {body!r}"

    free_head = s3.head_object(Bucket=dest, Key="free.txt")
    assert free_head.get("ObjectLockLegalHoldStatus", "OFF") == "OFF", (
        f"the replica of an unheld object reads legal hold {free_head.get('ObjectLockLegalHoldStatus')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
