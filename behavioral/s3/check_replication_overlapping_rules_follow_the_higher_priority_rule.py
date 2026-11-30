"""replication-overlapping-rules-follow-the-higher-priority-rule."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-overlapping-rules-follow-the-higher-priority-rule"
GROUP = "replication"
SERVICES = ["s3"]

_TAG = [{"Key": "sim2real", "Value": "replication-priority"}]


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


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _versioned_bucket(ctx, s3, name: str) -> None:
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda b=name: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": _TAG})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})


def _delete_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _replication_role(ctx, iam, source: str, dest: str) -> str:
    role = ctx.unique_name("sim2real-repl-prio-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAG)["Role"]["Arn"]
    policy = "replicate-own-buckets"
    ctx.on_cleanup(_teardown(lambda r=role: _delete_role(iam, r, policy), "NoSuchEntity"))
    permissions = {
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
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(permissions))
    return arn


def _put_replication(ctx, s3, source: str, config: dict) -> None:
    """PutBucketReplication, retried while a brand-new role is not yet accepted."""
    delay = 2.0
    for _attempt in range(10):
        try:
            s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=config)
            return
        except ClientError as exc:
            # A role IAM created moments ago can be refused until it propagates.
            if exc.response["Error"]["Code"] != "InvalidRequest" or ctx.time_left() < 60:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("PutBucketReplication never accepted the replication role")


def _replica_storage_class(ctx, s3, dest: str, key: str) -> str:
    """Poll the destination until the replica of ``key`` exists; return its storage class."""
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 60.0)
    while True:
        try:
            head = s3.head_object(Bucket=dest, Key=key)
            return head.get("StorageClass", "STANDARD")
        except ClientError as exc:
            if exc.response["ResponseMetadata"]["HTTPStatusCode"] != 404:
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"no replica of {key!r} reached the destination bucket")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """When several replication rules to one destination match an object, S3 replicates it by the
    rule with the highest Priority number, whatever the rules' order or prefix lengths; an object
    only the lowest rule matches follows that rule.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ReplicationRule.html
    Reference: https://docs.aws.amazon.com/help-panel/AmazonS3/latest/console/hp-replication-edit-priority-page.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = ctx.unique_name("sim2real-prio-src-")
    dest = ctx.unique_name("sim2real-prio-dst-")
    # The role is deleted last, after both buckets and the configuration that names it are gone.
    role_arn = _replication_role(ctx, iam, source, dest)
    _versioned_bucket(ctx, s3, dest)
    _versioned_bucket(ctx, s3, source)

    def rule(rule_id: str, priority: int, prefix: str, storage_class: str) -> dict:
        return {
            "ID": rule_id, "Priority": priority, "Status": "Enabled",
            "Filter": {"Prefix": prefix},
            "DeleteMarkerReplication": {"Status": "Disabled"},
            "Destination": {"Bucket": f"arn:aws:s3:::{dest}", "StorageClass": storage_class},
        }

    config = {
        "Role": role_arn,
        "Rules": [
            rule("broad-low", 1, "shared/", "STANDARD_IA"),
            rule("middle-high", 5, "shared/hot/", "ONEZONE_IA"),
            rule("narrow-mid", 3, "shared/hot/x", "INTELLIGENT_TIERING"),
        ],
    }
    _put_replication(ctx, s3, source, config)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket_replication(Bucket=source), "NoSuchBucket"))
    stored = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    got = sorted((r["ID"], r["Priority"]) for r in stored)
    assert got == [("broad-low", 1), ("middle-high", 5), ("narrow-mid", 3)], (
        f"stored rules are {got!r}"
    )

    # Matched by all three rules: neither the first- or last-listed nor the longest-prefix rule.
    every, low_only, neither = "shared/hot/x-all.txt", "shared/low-only.txt", "elsewhere/none.txt"
    for key in (every, low_only, neither):
        s3.put_object(Bucket=source, Key=key, Body=f"payload of {key}".encode())

    untouched = s3.head_object(Bucket=source, Key=neither)
    assert "ReplicationStatus" not in untouched, (
        f"an object no rule matches carries ReplicationStatus "
        f"{untouched.get('ReplicationStatus')!r}; expected none"
    )

    high = _replica_storage_class(ctx, s3, dest, every)
    assert high == "ONEZONE_IA", (
        f"the object all three rules match was replicated as {high!r}; the priority-5 rule says "
        f"'ONEZONE_IA', the priority-3 rule 'INTELLIGENT_TIERING' and the priority-1 rule "
        f"'STANDARD_IA'"
    )
    low = _replica_storage_class(ctx, s3, dest, low_only)
    assert low == "STANDARD_IA", (
        f"the object only the priority-1 rule matches was replicated as {low!r}, not 'STANDARD_IA'"
    )

    replica = s3.get_object(Bucket=dest, Key=every)
    body = replica["Body"].read()
    assert body == f"payload of {every}".encode(), f"replica body is {body!r}"
    assert replica.get("ReplicationStatus") == "REPLICA", (
        f"the destination copy reports ReplicationStatus {replica.get('ReplicationStatus')!r}"
    )
    assert s3.list_objects_v2(Bucket=dest, Prefix="elsewhere/")["KeyCount"] == 0, (
        "an object no rule matches appeared in the destination bucket"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
