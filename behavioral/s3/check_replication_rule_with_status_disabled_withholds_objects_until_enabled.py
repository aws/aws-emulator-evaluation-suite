"""replication-rule-with-status-disabled-withholds-objects-until-enabled."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-rule-with-status-disabled-withholds-objects-until-enabled"
GROUP = "replication"
SERVICES = ["s3"]

_LIVE = "live/"
_HELD = "held/"
# Same-Region replication of a small object usually lands in seconds; S3 documents no upper bound.
_LANDING_WAIT_S = 600.0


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


def _bucket(ctx, s3, name: str) -> None:
    create = {"Bucket": name}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=name: _purge(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})


def _purge(s3, bucket: str) -> None:
    """Drop the replication rules, every version and marker, then the bucket."""
    s3.delete_bucket_replication(Bucket=bucket)
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _role(ctx, source: str, dest: str) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-srr-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
         "Resource": f"arn:aws:s3:::{source}"},
        {"Effect": "Allow",
         "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                    "s3:GetObjectVersionTagging"],
         "Resource": f"arn:aws:s3:::{source}/*"},
        {"Effect": "Allow", "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
         "Resource": f"arn:aws:s3:::{dest}/*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="replicate", PolicyDocument=json.dumps(grants))
    return arn


def _config(role_arn: str, dest: str, held_status: str) -> dict:
    def rule(rule_id, prefix, status, priority):
        return {"ID": rule_id, "Status": status, "Priority": priority,
                "Filter": {"Prefix": prefix},
                "DeleteMarkerReplication": {"Status": "Disabled"},
                "Destination": {"Bucket": f"arn:aws:s3:::{dest}"}}

    return {"Role": role_arn, "Rules": [rule("live-rule", _LIVE, "Enabled", 1),
                                        rule("held-rule", _HELD, held_status, 2)]}


def _put_config(ctx, s3, source: str, config: dict) -> None:
    """PutBucketReplication, retried while a role created moments ago becomes usable."""
    deadline = time.monotonic() + max(15.0, min(120.0, ctx.time_left() - 60.0))
    delay = 1.0
    for _ in range(10):
        try:
            s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=config)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequest" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("PutBucketReplication never accepted the replication role")


def _replicated(ctx, s3, source: str, key: str) -> None:
    """Poll the source object until its ReplicationStatus is COMPLETED; FAILED raises at once."""
    deadline = time.monotonic() + max(30.0, min(_LANDING_WAIT_S, ctx.time_left() - 90.0))
    status = s3.head_object(Bucket=source, Key=key).get("ReplicationStatus")
    while status != "COMPLETED":
        assert status != "FAILED", f"replication of {key!r} reported FAILED"
        if time.monotonic() > deadline:
            raise AssertionError(f"{key!r} never reached ReplicationStatus COMPLETED; last {status!r}")
        time.sleep(2.0)
        status = s3.head_object(Bucket=source, Key=key).get("ReplicationStatus")


def _dest_keys(s3, dest: str, prefix: str) -> list:
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=dest, Prefix=prefix)
    return [v["Key"] for page in pages for v in page.get("Versions", [])]


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A replication rule whose Status is Disabled copies nothing while an Enabled rule beside it
    replicates; switching the same rule to Enabled makes a new object under its prefix replicate.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-add-config.html
    """
    s3 = ctx.client("s3")
    source = ctx.unique_name("sim2real-srr-src-")
    dest = ctx.unique_name("sim2real-srr-dst-")
    # The role is removed last and the source, which holds the rules, before the destination.
    role_arn = _role(ctx, source, dest)
    _bucket(ctx, s3, dest)
    _bucket(ctx, s3, source)

    _put_config(ctx, s3, source, _config(role_arn, dest, "Disabled"))
    rules = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    statuses = {r["ID"]: r["Status"] for r in rules}
    assert statuses == {"live-rule": "Enabled", "held-rule": "Disabled"}, (
        f"GetBucketReplication reports rule statuses {statuses!r}"
    )

    live_body, held_body = b"live-object-payload", b"held-object-payload"
    s3.put_object(Bucket=source, Key=f"{_LIVE}one.txt", Body=live_body)
    s3.put_object(Bucket=source, Key=f"{_HELD}one.txt", Body=held_body)

    started = time.monotonic()
    _replicated(ctx, s3, source, f"{_LIVE}one.txt")
    latency_s = time.monotonic() - started
    copy = s3.get_object(Bucket=dest, Key=f"{_LIVE}one.txt")["Body"].read()
    assert copy == live_body, f"the replica under {_LIVE!r} holds {copy!r}, expected {live_body!r}"

    held_head = s3.head_object(Bucket=source, Key=f"{_HELD}one.txt")
    assert "ReplicationStatus" not in held_head, (
        f"an object matched only by the disabled rule reports ReplicationStatus "
        f"{held_head.get('ReplicationStatus')!r}; S3 sets none for an object no enabled rule selects"
    )
    # Absence is held for three times the enabled rule's measured latency on the same buckets.
    window_end = time.monotonic() + max(10.0, 3.0 * latency_s)
    seen = _dest_keys(s3, dest, _HELD)
    while not seen and time.monotonic() < window_end:
        time.sleep(2.0)
        seen = _dest_keys(s3, dest, _HELD)
    assert seen == [], f"the disabled rule still delivered {seen!r} to the destination"

    s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=_config(role_arn, dest, "Enabled"))
    s3.put_object(Bucket=source, Key=f"{_HELD}two.txt", Body=held_body)
    _replicated(ctx, s3, source, f"{_HELD}two.txt")
    copy = s3.get_object(Bucket=dest, Key=f"{_HELD}two.txt")["Body"].read()
    assert copy == held_body, (
        f"once enabled, the rule's replica holds {copy!r}, expected {held_body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
