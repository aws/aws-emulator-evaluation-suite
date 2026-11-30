"""replication-v1-prefix-rule-replicates-objects-and-user-delete-markers."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-v1-prefix-rule-replicates-objects-and-user-delete-markers"
GROUP = "replication"
SERVICES = ["s3"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _ignore_missing(undo, *codes):
    """Run ``undo``; only the listed not-found codes count as already gone."""
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return go


def _wipe_bucket(s3, bucket: str) -> None:
    """Remove every version and delete marker in ``bucket``, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _versioned_bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=name: _wipe_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _replication_role(ctx, iam, source: str, dest: str) -> str:
    """A role S3 assumes, allowed only the replication actions on these two buckets."""
    role = ctx.unique_name("sim2real-s3v1rep-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
             "Resource": f"arn:aws:s3:::{source}"},
            {"Effect": "Allow",
             "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                        "s3:GetObjectVersionTagging"],
             "Resource": f"arn:aws:s3:::{source}/*"},
            {"Effect": "Allow",
             "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
             "Resource": f"arn:aws:s3:::{dest}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="replicate", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="replicate"), "NoSuchEntity"))
    iam.get_waiter("role_exists").wait(RoleName=role, WaiterConfig={"Delay": 1, "MaxAttempts": 30})
    return arn


def _wait_for(ctx, read, what: str, *, cap_s: float = 900.0):
    """Poll ``read()`` until it returns something truthy, inside the check's remaining time."""
    deadline = time.monotonic() + max(30.0, min(cap_s, ctx.time_left() - 60.0))
    pause = 1.0
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen before the deadline")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _head(s3, bucket: str, key: str):
    try:
        return s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("404", "NoSuchKey"):
            return None
        raise


def _hold_absent(ctx, s3, bucket: str, key: str, hold_s: float) -> None:
    """Re-read ``key`` in ``bucket`` for ``hold_s`` (the in-prefix control's own latency, floored);
    each read must find neither the object nor any version of it."""
    deadline = time.monotonic() + max(5.0, min(hold_s, ctx.time_left() - 120.0))
    while True:
        assert _head(s3, bucket, key) is None, "a key outside the rule's prefix was replicated"
        page = s3.list_object_versions(Bucket=bucket, Prefix=key)
        assert not page.get("Versions") and not page.get("DeleteMarkers"), (
            f"the destination lists versions of a key outside the rule's prefix: {page.get('Versions')!r}")
        if time.monotonic() > deadline:
            return
        time.sleep(2.0)


def _markers(s3, bucket: str, key: str) -> list:
    page = s3.list_object_versions(Bucket=bucket, Prefix=key)
    return [m for m in page.get("DeleteMarkers") or [] if m["Key"] == key]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A rule-level Prefix (XML V1) replication rule reads back without a Filter, copies only keys
    under its prefix, and replicates the delete marker a user's unversioned delete leaves.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-add-config.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = _versioned_bucket(ctx, s3, "sim2real-v1src-")
    dest = _versioned_bucket(ctx, s3, "sim2real-v1dst-")
    role_arn = _replication_role(ctx, iam, source, dest)

    rule = {"ID": "v1-keep", "Prefix": "keep/", "Status": "Enabled",
            "Destination": {"Bucket": f"arn:aws:s3:::{dest}"}}
    s3.put_bucket_replication(Bucket=source,
                              ReplicationConfiguration={"Role": role_arn, "Rules": [rule]})
    ctx.on_cleanup(lambda: s3.delete_bucket_replication(Bucket=source))

    stored = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]
    assert stored["Role"] == role_arn, "GetBucketReplication returned a different role ARN"
    assert len(stored["Rules"]) == 1, f"expected one rule back, got {stored['Rules']!r}"
    got = stored["Rules"][0]
    assert got.get("Prefix") == "keep/", f"the V1 rule's Prefix read back as {got.get('Prefix')!r}"
    assert "Filter" not in got, f"a V1 rule read back with a Filter: {got.get('Filter')!r}"
    assert "DeleteMarkerReplication" not in got, (
        f"a V1 rule read back with DeleteMarkerReplication: {got.get('DeleteMarkerReplication')!r}")
    assert got["Destination"]["Bucket"] == f"arn:aws:s3:::{dest}", (
        f"destination read back as {got['Destination']!r}")

    body = b"replicated under the V1 prefix\n"
    # The out-of-prefix key is written first, so it has had longer than the in-prefix control.
    s3.put_object(Bucket=source, Key="skip/doc.txt", Body=b"outside the prefix\n")
    started = time.monotonic()
    s3.put_object(Bucket=source, Key="keep/doc.txt", Body=body)

    replica = _wait_for(ctx, lambda: _head(s3, dest, "keep/doc.txt"),
                        "the in-prefix object reaching the destination")
    latency = time.monotonic() - started
    assert replica.get("ReplicationStatus") == "REPLICA", (
        f"the destination copy carries ReplicationStatus {replica.get('ReplicationStatus')!r}")
    copied = s3.get_object(Bucket=dest, Key="keep/doc.txt")["Body"].read()
    assert copied == body, f"the replica's bytes differ: {copied!r}"
    _wait_for(ctx, lambda: s3.head_object(Bucket=source, Key="keep/doc.txt").get(
        "ReplicationStatus") == "COMPLETED", "the source object's ReplicationStatus reaching COMPLETED")

    outside = s3.head_object(Bucket=source, Key="skip/doc.txt")
    assert "ReplicationStatus" not in outside, (
        f"a key outside the rule's prefix carries ReplicationStatus {outside['ReplicationStatus']!r}")
    _hold_absent(ctx, s3, dest, "skip/doc.txt", max(10.0, min(latency, 120.0)))

    s3.delete_object(Bucket=source, Key="keep/doc.txt")
    assert _markers(s3, source, "keep/doc.txt"), "the unversioned delete left no delete marker"
    marker = _wait_for(ctx, lambda: _markers(s3, dest, "keep/doc.txt"),
                       "the user's delete marker reaching the destination")
    assert len(marker) == 1 and marker[0]["IsLatest"], (
        f"the destination's delete markers for the key are {marker!r}")
    assert _head(s3, dest, "keep/doc.txt") is None, (
        "the destination still serves the key after its delete marker replicated")
    versions = s3.list_object_versions(Bucket=dest, Prefix="keep/doc.txt").get("Versions") or []
    assert [v["Key"] for v in versions] == ["keep/doc.txt"], (
        f"the replicated delete marker must leave the replica version in place; versions {versions!r}")
    assert _head(s3, dest, "skip/doc.txt") is None, (
        "a key outside the rule's prefix reached the destination after later in-prefix events")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
