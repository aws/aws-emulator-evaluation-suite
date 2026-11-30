"""update-object-encryption-on-replicated-source-leaves-replica-unchanged."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-object-encryption-on-replicated-source-leaves-replica-unchanged"
GROUP = "replication"
SERVICES = ["s3"]


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _gone_ok(undo, *codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _empty_versioned(s3, name):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
        for item in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
            s3.delete_object(Bucket=name, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=name)


def _purge_key(s3, bucket, key):
    """Delete every version of ``key`` encrypted under the check's key, then confirm it is gone."""
    for version in _key_versions(s3, bucket, key):
        s3.delete_object(Bucket=bucket, Key=key, VersionId=version["VersionId"])
    for _ in range(10):
        if not _key_versions(s3, bucket, key):
            return
        time.sleep(1.0)
    raise AssertionError(f"{key!r} still lists versions after they were deleted")


def _versioned_bucket(ctx, s3, prefix):
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    _on_cleanup(ctx, _gone_ok(lambda: _empty_versioned(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _key_versions(s3, bucket, key):
    """Every version of exactly ``key`` in ``bucket``."""
    found = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        found += [v for v in page.get("Versions") or [] if v["Key"] == key]
    return found


def _replicated(s3, bucket, key, budget_s):
    """Seconds until ``key`` is readable in the destination ``bucket``, and its head."""
    start = time.monotonic()
    delay = 1.0
    while True:
        try:
            return time.monotonic() - start, s3.head_object(Bucket=bucket, Key=key)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("404", "NoSuchKey"):
                raise
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"{key!r} was not replicated within {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _put_replication(ctx, s3, bucket, config):
    """PutBucketReplication, retried while a just-created role may not yet validate; a target that
    sees the role at once passes on the first try."""
    deadline = time.monotonic() + max(15.0, min(120.0, (ctx.time_left() or 600) * 0.2))
    delay = 2.0
    attempts = 8
    for attempt in range(attempts):
        try:
            return s3.put_bucket_replication(Bucket=bucket, ReplicationConfiguration=config)
        except ClientError as exc:
            if (exc.response["Error"]["Code"] not in ("InvalidArgument", "InvalidRequest")
                    or attempt == attempts - 1 or time.monotonic() + delay > deadline):
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
    raise AssertionError("PutBucketReplication made no attempt")


def _wait_budget(ctx, share):
    return max(30.0, (ctx.time_left() or 600) * share)


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Re-encrypting a replicated source object with UpdateObjectEncryption changes only the source:
    the replica keeps its SSE-S3 encryption and gains no version, while new writes still replicate.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/update-sse-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    iam = ctx.client("iam")

    key_arn = kms.create_key(
        Description="sim2real object re-encryption key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, lambda: _schedule_key_deletion(kms, KeyId=key_arn, PendingWindowInDays=7))

    source = _versioned_bucket(ctx, s3, "sim2real-uoe-src-")
    replica = _versioned_bucket(ctx, s3, "sim2real-uoe-dst-")

    role = ctx.unique_name("sim2real-uoe-repl-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    _on_cleanup(ctx, _gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
         "Resource": f"arn:aws:s3:::{source}"},
        {"Effect": "Allow",
         "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                    "s3:GetObjectVersionTagging"],
         "Resource": f"arn:aws:s3:::{source}/*"},
        {"Effect": "Allow", "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
         "Resource": f"arn:aws:s3:::{replica}/*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="replicate", PolicyDocument=json.dumps(grants))
    _on_cleanup(ctx, _gone_ok(lambda: iam.delete_role_policy(RoleName=role, PolicyName="replicate"),
                            "NoSuchEntity"))

    _put_replication(ctx, s3, source, {
        "Role": role_arn,
        "Rules": [{"ID": "all", "Status": "Enabled", "Priority": 1, "Filter": {},
                   "DeleteMarkerReplication": {"Status": "Disabled"},
                   "Destination": {"Bucket": f"arn:aws:s3:::{replica}"}}],
    })
    _on_cleanup(ctx, _gone_ok(lambda: s3.delete_bucket_replication(Bucket=source), "NoSuchBucket"))

    first = s3.put_object(Bucket=source, Key="ledger/first.txt", Body=b"first entry",
                          ServerSideEncryption="AES256")
    _, replica_head = _replicated(s3, replica, "ledger/first.txt", _wait_budget(ctx, 0.3))
    replica_version = replica_head.get("VersionId")
    assert isinstance(replica_version, str) and re.fullmatch(r"[A-Za-z0-9._+/=-]{16,1024}",
                                                              replica_version), (
        f"the replica's VersionId is not a version id of a versioned bucket: "
        f"{type(replica_version).__name__} of length {len(replica_version or '')}"
    )
    assert replica_head.get("ServerSideEncryption") == "AES256", (
        f"the replica arrived encrypted as {replica_head.get('ServerSideEncryption')!r}"
    )
    assert replica_head.get("ReplicationStatus") == "REPLICA", (
        f"the destination copy reports ReplicationStatus {replica_head.get('ReplicationStatus')!r}"
    )

    s3.update_object_encryption(
        Bucket=source, Key="ledger/first.txt",
        ObjectEncryption={"SSEKMS": {"KMSKeyArn": key_arn}},
    )
    _on_cleanup(ctx, _gone_ok(lambda: _purge_key(s3, source, "ledger/first.txt"), "NoSuchBucket"))
    src_head = s3.head_object(Bucket=source, Key="ledger/first.txt")
    assert (src_head.get("ServerSideEncryption"), src_head.get("SSEKMSKeyId")) == ("aws:kms", key_arn), (
        f"the source object is encrypted as {src_head.get('ServerSideEncryption')!r} "
        f"under a key matching ours: {src_head.get('SSEKMSKeyId') == key_arn}"
    )
    assert src_head["ETag"] == first["ETag"], (
        f"re-encryption changed the source ETag from {first['ETag']!r} to {src_head['ETag']!r}"
    )

    # The replication channel still works after the update: its latency bounds the window below.
    s3.put_object(Bucket=source, Key="ledger/second.txt", Body=b"second entry",
                  ServerSideEncryption="AES256")
    latency, second_head = _replicated(s3, replica, "ledger/second.txt", _wait_budget(ctx, 0.3))
    assert second_head.get("ReplicationStatus") == "REPLICA", (
        f"the second write replicated with status {second_head.get('ReplicationStatus')!r}"
    )

    window = min(max(10.0, 3 * latency), _wait_budget(ctx, 0.4))
    deadline = time.monotonic() + window
    extra = []
    while True:
        versions = _key_versions(s3, replica, "ledger/first.txt")
        if len(versions) != 1:
            extra = versions
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(1.0)
    assert extra == [], (
        f"the replica of the re-encrypted object now has {len(extra)} versions, expected 1"
    )

    after = s3.head_object(Bucket=replica, Key="ledger/first.txt")
    assert (after.get("ServerSideEncryption"), after.get("SSEKMSKeyId")) == ("AES256", None), (
        f"the replica's encryption became {after.get('ServerSideEncryption')!r} "
        f"(KMS key present: {after.get('SSEKMSKeyId') is not None})"
    )
    assert after.get("VersionId") == replica_version, (
        "the replica's current version changed after the source was re-encrypted"
    )
    body = s3.get_object(Bucket=replica, Key="ledger/first.txt")["Body"].read()
    assert body == b"first entry", f"the replica's content is {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
