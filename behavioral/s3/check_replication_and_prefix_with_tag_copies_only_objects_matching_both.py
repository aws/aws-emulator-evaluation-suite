"""replication-and-prefix-with-tag-copies-only-objects-matching-both."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-and-prefix-with-tag-copies-only-objects-matching-both"
GROUP = "replication-filters"
SERVICES = ["s3"]

_PREFIX = "outbound/"
_TAG = {"Key": "ship", "Value": "yes"}


def _wait_cap(ctx, cap_s: float) -> float:
    """Seconds a wait may use: cap_s, held under the runner's remaining budget, never below 5 s."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - 30.0))


def _versioned_bucket(ctx, s3, name: str) -> None:
    """Create name as a tagged, versioning-enabled bucket whose deletion is registered at once."""
    create = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})


def _drop_bucket(s3, bucket: str) -> None:
    """Remove replication, every version and marker, then the bucket; NoSuchBucket means gone."""
    try:
        s3.delete_bucket_replication(Bucket=bucket)
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_role(iam, role: str, policy: str) -> None:
    """Delete the inline policy and then the role; NoSuchEntity means already gone."""
    for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
                 lambda: iam.delete_role(RoleName=role)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _copy_role(ctx, source: str, dest: str) -> str:
    """A role S3 may assume, granted inline exactly what replicating source into dest needs."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-rpt-role-")
    policy = "replicate-outbound"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    made = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r, policy))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
         "Resource": f"arn:aws:s3:::{source}"},
        {"Effect": "Allow",
         "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                    "s3:GetObjectVersionTagging"],
         "Resource": f"arn:aws:s3:::{source}/*"},
        {"Effect": "Allow", "Action": ["s3:ReplicateObject", "s3:ReplicateTags"],
         "Resource": f"arn:aws:s3:::{dest}/*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(grants))
    return made["Role"]["Arn"]


def _install(ctx, s3, bucket: str, config: dict) -> None:
    """PutBucketReplication, retried while a new role is not yet usable (4xx only, bounded)."""
    limit = _wait_cap(ctx, 90.0)
    start = time.monotonic()
    for attempt in range(1, 11):
        try:
            s3.put_bucket_replication(Bucket=bucket, ReplicationConfiguration=config)
            return
        except ClientError as exc:
            status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 500)
            if status >= 500 or attempt == 10 or time.monotonic() - start > limit:
                raise
        time.sleep(min(2.0 * attempt, 10.0))


def _tag_of(s3, bucket: str, key: str):
    return s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]


def _dest_has(s3, bucket: str, key: str) -> bool:
    try:
        s3.head_object(Bucket=bucket, Key=key)
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "404":
            return False
        raise


def _first_pending(ctx, s3, bucket: str, body: bytes):
    """Write fresh matching keys until S3 marks one for replication; return (key, status).

    A configuration that already reads back can reach the write path a little later, and
    the status is decided per write, so each round writes a new key."""
    limit = _wait_cap(ctx, 180.0)
    start = time.monotonic()
    n = 0
    while True:
        n += 1
        key = f"{_PREFIX}match-{n:02d}"
        s3.put_object(Bucket=bucket, Key=key, Body=body, Tagging=f"{_TAG['Key']}={_TAG['Value']}")
        status = s3.head_object(Bucket=bucket, Key=key).get("ReplicationStatus")
        if status is not None:
            return key, status
        if n >= 15 or time.monotonic() - start > limit:
            raise AssertionError(
                f"no object under {_PREFIX!r} tagged {_TAG!r} got a ReplicationStatus after {n} writes"
            )
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A replication rule whose And filter joins a prefix and a tag copies an object only when it
    has both: the match replicates with its bytes and tag, and prefix-only or tag-only objects get
    no ReplicationStatus and never reach the destination.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-add-config.html
    """
    s3 = ctx.client("s3")
    source = ctx.unique_name("sim2real-rpt-src-")
    dest = ctx.unique_name("sim2real-rpt-dst-")
    # The role goes first so that its teardown runs after both buckets are gone.
    role_arn = _copy_role(ctx, source, dest)
    _versioned_bucket(ctx, s3, dest)
    _versioned_bucket(ctx, s3, source)

    rule_filter = {"And": {"Prefix": _PREFIX, "Tags": [dict(_TAG)]}}
    _install(ctx, s3, source, {
        "Role": role_arn,
        "Rules": [{"ID": "prefix-and-tag", "Status": "Enabled", "Priority": 1,
                   "Filter": rule_filter,
                   "DeleteMarkerReplication": {"Status": "Disabled"},
                   "Destination": {"Bucket": f"arn:aws:s3:::{dest}"}}],
    })
    stored = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    assert [r.get("Filter") for r in stored] == [rule_filter], (
        f"GetBucketReplication filters {[r.get('Filter') for r in stored]!r}, expected {[rule_filter]!r}"
    )

    payload = f"cargo bound for {dest}".encode()
    key, first = _first_pending(ctx, s3, source, payload)
    assert first in ("PENDING", "COMPLETED"), (
        f"the matching object {key!r} started with ReplicationStatus {first!r}"
    )

    misses = {
        f"{_PREFIX}untagged": None,
        f"{_PREFIX}other-value": "ship=no",
        "inbound/tagged": f"{_TAG['Key']}={_TAG['Value']}",
    }
    statuses = {}
    for name, tagging in misses.items():
        extra = {"Tagging": tagging} if tagging else {}
        s3.put_object(Bucket=source, Key=name, Body=payload, **extra)
        statuses[name] = s3.head_object(Bucket=source, Key=name).get("ReplicationStatus")
    assert statuses == {name: None for name in misses}, (
        f"objects missing the prefix or the tag carry ReplicationStatus {statuses!r}; S3 sets it "
        f"only on objects a rule selects"
    )

    limit = _wait_cap(ctx, 600.0)
    start = time.monotonic()
    status = first
    while status != "COMPLETED":
        assert status == "PENDING", f"{key!r} replication ended {status!r}, expected COMPLETED"
        if time.monotonic() - start > limit:
            raise AssertionError(f"{key!r} still {status!r} after {limit:.0f}s")
        time.sleep(2.0)
        status = s3.head_object(Bucket=source, Key=key).get("ReplicationStatus")
    latency = time.monotonic() - start

    replica = s3.get_object(Bucket=dest, Key=key)
    assert replica["Body"].read() == payload, f"the replica of {key!r} holds different bytes"
    assert replica.get("ReplicationStatus") == "REPLICA", (
        f"the destination copy reports ReplicationStatus {replica.get('ReplicationStatus')!r}"
    )
    assert _tag_of(s3, dest, key) == [_TAG], (
        f"the replica carries tags {_tag_of(s3, dest, key)!r}, expected {[_TAG]!r}"
    )

    # The misses were written after the match was already marked, so hold their absence for a
    # window sized from the match's own measured replication time.
    window = min(max(10.0, 3.0 * latency), _wait_cap(ctx, 300.0))
    deadline = time.monotonic() + window
    arrived = set()
    while True:
        arrived |= {name for name in misses if _dest_has(s3, dest, name)}
        if time.monotonic() >= deadline:
            break
        time.sleep(2.0)
    assert arrived == set(), f"objects outside the And filter reached the destination: {sorted(arrived)!r}"
    after = {name: s3.head_object(Bucket=source, Key=name).get("ReplicationStatus") for name in misses}
    assert after == {name: None for name in misses}, f"misses later gained ReplicationStatus {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
