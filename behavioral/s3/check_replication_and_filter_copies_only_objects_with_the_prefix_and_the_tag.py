"""replication-and-filter-copies-only-objects-with-the-prefix-and-the-tag."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-and-filter-copies-only-objects-with-the-prefix-and-the-tag"
GROUP = "replication"
SERVICES = ["s3"]

# Replication is asynchronous; S3 documents most objects replicating within 15 minutes.
_REPLICATION_WAIT_S = 900
_ROLE_WAIT_S = 120

_TAG = {"Key": "route", "Value": "copy"}
_OBJECTS = {
    "ship/match.txt": "route=copy",
    "ship/untagged.txt": "",
    "ship/other-value.txt": "route=keep",
    "hold/tagged.txt": "route=copy",
}
_MATCH = "ship/match.txt"


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A replication rule whose filter is And{Prefix, Tag} copies only an object with both the
    prefix and the tag: the replica carries its bytes and tag, and the other objects stay uncopied.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-add-config.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = ctx.unique_name("sim2real-rpand-src-").lower()
    dest = ctx.unique_name("sim2real-rpand-dst-").lower()
    # The role outlives both buckets in teardown: its cleanup is registered first.
    role_arn = _replication_role(ctx, iam, source, dest)
    _versioned_bucket(ctx, s3, source)
    _versioned_bucket(ctx, s3, dest)
    _await_role(ctx, role_arn, source)

    s3.put_bucket_replication(
        Bucket=source,
        ReplicationConfiguration={
            "Role": role_arn,
            "Rules": [
                {
                    "ID": "prefix-and-tag",
                    "Priority": 1,
                    "Status": "Enabled",
                    "Filter": {"And": {"Prefix": "ship/", "Tags": [_TAG]}},
                    "DeleteMarkerReplication": {"Status": "Disabled"},
                    "Destination": {"Bucket": f"arn:aws:s3:::{dest}"},
                }
            ],
        },
    )
    stored = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"][0]
    assert stored["Filter"] == {"And": {"Prefix": "ship/", "Tags": [_TAG]}}, (
        f"the stored rule filter is {stored['Filter']!r}"
    )

    bodies = {key: f"{key} {uuid.uuid4().hex}".encode() for key in _OBJECTS}
    for key, tagging in _OBJECTS.items():
        s3.put_object(Bucket=source, Key=key, Body=bodies[key], Tagging=tagging)

    started = time.monotonic()
    status = _poll(
        lambda: s3.head_object(Bucket=source, Key=_MATCH).get("ReplicationStatus"),
        lambda st: st == "COMPLETED",
        _wait_s(ctx, _REPLICATION_WAIT_S),
        f"{_MATCH!r} to reach ReplicationStatus COMPLETED",
    )
    latency = time.monotonic() - started
    assert status == "COMPLETED", f"the matching object's ReplicationStatus is {status!r}"

    replica = s3.get_object(Bucket=dest, Key=_MATCH)
    assert replica.get("ReplicationStatus") == "REPLICA", (
        f"the replica reports ReplicationStatus {replica.get('ReplicationStatus')!r}"
    )
    body = replica["Body"].read()
    assert body == bodies[_MATCH], f"the replica holds {body!r}, not {bodies[_MATCH]!r}"
    replica_tags = s3.get_object_tagging(Bucket=dest, Key=_MATCH)["TagSet"]
    assert replica_tags == [_TAG], f"the replica carries tags {replica_tags!r}, expected [{_TAG!r}]"

    # A rule matching nothing else leaves the other objects out; hold that over 3x the latency.
    window = max(15.0, 3 * latency)
    deadline = time.monotonic() + window
    while True:
        extra = sorted(_dest_keys(s3, dest) - {_MATCH})
        assert extra == [], f"objects outside the And filter were replicated: {extra!r}"
        if time.monotonic() >= deadline:
            break
        time.sleep(max(2.0, window / 15))  # poll-interval: about 15 reads across the hold

    for key in sorted(set(_OBJECTS) - {_MATCH}):
        head = s3.head_object(Bucket=source, Key=key)
        assert "ReplicationStatus" not in head, (
            f"{key!r}, outside the And filter, reports ReplicationStatus "
            f"{head.get('ReplicationStatus')!r}"
        )


def _wait_s(ctx, cap: float) -> float:
    """A wait under the check's remaining budget, never below a floor."""
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 120.0))


def _poll(probe, done, timeout_s, what):
    """Read first, then every 2 s, until ``done(value)``; raise quoting the last value on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {timeout_s:.0f}s waiting for {what}; last {value!r}")
        time.sleep(2.0)


def _dest_keys(s3, bucket) -> set:
    return {
        item["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for item in page.get("Contents", [])
    }


def _versioned_bucket(ctx, s3, bucket):
    """Create ``bucket`` versioned and tagged in the check's Region, its cleanup registered at once."""
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})


def _replication_role(ctx, iam, source, dest) -> str:
    """The role S3 assumes to replicate source into dest; this account may assume it as well."""
    name = ctx.unique_name("sim2real-rpand-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
             "Action": "sts:AssumeRole"},
            {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "sts:AssumeRole"},
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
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
    iam.put_role_policy(RoleName=name, PolicyName="replicate", PolicyDocument=json.dumps(policy))
    return arn


def _await_role(ctx, role_arn, source):
    """Wait until the new role can be assumed and its policy reads the source bucket."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + _wait_s(ctx, _ROLE_WAIT_S)
    delay = 1.0
    for _ in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="propagation")["Credentials"]
            ctx.client("s3", creds={
                "aws_access_key_id": creds["AccessKeyId"],
                "aws_secret_access_key": creds["SecretAccessKey"],
                "aws_session_token": creds["SessionToken"],
            }).list_objects_v2(Bucket=source, MaxKeys=1)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "InvalidClientTokenId"):
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("the replication role was still not usable after 10 attempts")


def _empty_and_delete(s3, bucket):
    """Delete every version and marker, then the bucket; only NoSuchBucket means it is gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _delete_role(iam, name):
    """Delete the inline policy and the role; only NoSuchEntity means it is gone."""
    try:
        iam.delete_role_policy(RoleName=name, PolicyName="replicate")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
