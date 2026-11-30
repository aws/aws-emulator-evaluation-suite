"""replication-overlapping-rules-to-one-destination-follow-the-higher-priority."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-overlapping-rules-to-one-destination-follow-the-higher-priority"
GROUP = "replication"
SERVICES = ["s3"]

_REPLICATE_TIMEOUT_S = 600.0
_ROUTE_TAG = "route=cold"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_versioned_bucket(s3, bucket: str) -> None:
    """Delete every version and delete marker in ``bucket``, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if doomed:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
                if errors:
                    raise AssertionError(f"DeleteObjects kept {len(errors)} version(s): {errors[:2]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _versioned_bucket(ctx, s3, bucket: str) -> None:
    """Create ``bucket`` versioned in ctx.region, its teardown registered at once."""
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _remove_versioned_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})


def _replication_role(ctx, iam, source: str, dest: str) -> str:
    """A role S3 assumes to copy ``source`` into ``dest``, granted inline; returns its ARN."""
    name = ctx.unique_name("sim2real-repl-prio-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
         "Resource": f"arn:aws:s3:::{source}"},
        {"Effect": "Allow",
         "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                    "s3:GetObjectVersionTagging"],
         "Resource": f"arn:aws:s3:::{source}/*"},
        {"Effect": "Allow", "Action": ["s3:ReplicateObject", "s3:ReplicateTags"],
         "Resource": f"arn:aws:s3:::{dest}/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="replicate", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="replicate"), "NoSuchEntity"))
    return arn


def _rules(dest: str, prefix_priority: int, tag_priority: int) -> list:
    """A prefix rule and a tag rule into one destination, each naming its own replica class."""
    target = f"arn:aws:s3:::{dest}"
    return [
        {"ID": "by-tag", "Status": "Enabled", "Priority": tag_priority,
         "Filter": {"Tag": {"Key": "route", "Value": "cold"}},
         "DeleteMarkerReplication": {"Status": "Disabled"},
         "Destination": {"Bucket": target, "StorageClass": "ONEZONE_IA"}},
        {"ID": "by-prefix", "Status": "Enabled", "Priority": prefix_priority,
         "Filter": {"Prefix": "batch/"},
         "DeleteMarkerReplication": {"Status": "Disabled"},
         "Destination": {"Bucket": target, "StorageClass": "STANDARD_IA"}},
    ]


def _configure(ctx, s3, source: str, role_arn: str, rules: list) -> None:
    """PutBucketReplication, retried while S3 cannot yet assume the newly created role."""
    config = {"Role": role_arn, "Rules": rules}
    deadline = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 120.0) - 120.0))
    for attempt in range(10):
        try:
            s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=config)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequest" or time.monotonic() > deadline:
                raise
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError("PutBucketReplication never accepted the new replication role")


def _replica_class(ctx, s3, source: str, dest: str, key: str) -> str:
    """Storage class of ``key``'s replica once the source reports it COMPLETED."""
    deadline = time.monotonic() + max(60.0, min(_REPLICATE_TIMEOUT_S, (ctx.time_left() or 0) - 90.0))
    status = None
    while time.monotonic() < deadline:
        status = s3.head_object(Bucket=source, Key=key).get("ReplicationStatus")
        if status == "COMPLETED":
            break
        time.sleep(2)
    assert status == "COMPLETED", f"{key!r} reached replication status {status!r}, not COMPLETED"
    replica = s3.head_object(Bucket=dest, Key=key)
    assert replica.get("ReplicationStatus") == "REPLICA", (
        f"the destination copy of {key!r} reports {replica.get('ReplicationStatus')!r}")
    return replica.get("StorageClass", "STANDARD")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """When two replication rules into one destination both match an object, its replica takes
    the higher-Priority rule's storage class, and swapping the priorities swaps the outcome.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-add-config.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = ctx.unique_name("sim2real-prio-src-")
    dest = ctx.unique_name("sim2real-prio-dst-")
    # The role is created first so its teardown runs after both buckets are gone.
    role_arn = _replication_role(ctx, iam, source, dest)
    _versioned_bucket(ctx, s3, source)
    _versioned_bucket(ctx, s3, dest)

    _configure(ctx, s3, source, role_arn, _rules(dest, prefix_priority=2, tag_priority=1))
    s3.put_object(Bucket=source, Key="batch/both-a.csv", Body=b"a", Tagging=_ROUTE_TAG)
    s3.put_object(Bucket=source, Key="loose/tag-only.csv", Body=b"t", Tagging=_ROUTE_TAG)
    s3.put_object(Bucket=source, Key="batch/prefix-only.csv", Body=b"p")

    both = _replica_class(ctx, s3, source, dest, "batch/both-a.csv")
    assert both == "STANDARD_IA", (
        f"an object matching both rules replicated as {both!r}; the prefix rule has priority 2")
    tag_only = _replica_class(ctx, s3, source, dest, "loose/tag-only.csv")
    assert tag_only == "ONEZONE_IA", f"an object matching only the tag rule replicated as {tag_only!r}"
    prefix_only = _replica_class(ctx, s3, source, dest, "batch/prefix-only.csv")
    assert prefix_only == "STANDARD_IA", (
        f"an object matching only the prefix rule replicated as {prefix_only!r}")

    _configure(ctx, s3, source, role_arn, _rules(dest, prefix_priority=1, tag_priority=2))
    rules = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    ranks = {r["ID"]: r["Priority"] for r in rules}
    assert ranks == {"by-tag": 2, "by-prefix": 1}, f"the swapped configuration reads {ranks!r}"
    s3.put_object(Bucket=source, Key="batch/both-b.csv", Body=b"b", Tagging=_ROUTE_TAG)
    swapped = _replica_class(ctx, s3, source, dest, "batch/both-b.csv")
    assert swapped == "ONEZONE_IA", (
        f"after the tag rule took priority 2 a doubly matched object replicated as {swapped!r}")
    body = s3.get_object(Bucket=dest, Key="batch/both-b.csv")["Body"].read()
    assert body == b"b", f"the replica of batch/both-b.csv holds {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
