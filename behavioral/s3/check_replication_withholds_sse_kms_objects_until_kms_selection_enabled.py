"""replication-withholds-sse-kms-objects-until-kms-selection-enabled."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-withholds-sse-kms-objects-until-kms-selection-enabled"
GROUP = "replication"
SERVICES = ["s3"]

_NOT_FOUND = ("404", "NoSuchKey", "NotFound")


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


def _gone_ok(*codes: str):
    """A cleanup wrapper that treats only ``codes`` as already deleted."""

    def wrap(undo):
        def run_undo() -> None:
            try:
                undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in codes:
                    raise

        return run_undo

    return wrap


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        _schedule_key_deletion(kms, **kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


def _new_key(ctx) -> str:
    kms = ctx.client("kms")
    arn = kms.create_key(
        Description="sim2real replication object key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx,
        lambda: _schedule_key_deletion_checked(kms, KeyId=arn, PendingWindowInDays=7)
    )
    return arn


def _purge(s3, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _versioned_bucket(ctx, s3, stem: str) -> str:
    name = ctx.unique_name(stem).lower()
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    _on_cleanup(ctx, _gone_ok("NoSuchBucket")(lambda: _purge(s3, name)))
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _role(ctx, partition: str, source: str, dest: str, key_arn: str) -> str:
    """The role S3 assumes to replicate, granted every action both phases need up front."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-repl-kms-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
             "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    _on_cleanup(ctx, _gone_ok("NoSuchEntity")(lambda: iam.delete_role(RoleName=name)))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
             "Resource": f"arn:{partition}:s3:::{source}"},
            {"Effect": "Allow",
             "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                        "s3:GetObjectVersionTagging"],
             "Resource": f"arn:{partition}:s3:::{source}/*"},
            {"Effect": "Allow",
             "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
             "Resource": f"arn:{partition}:s3:::{dest}/*"},
            {"Effect": "Allow",
             "Action": ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"],
             "Resource": key_arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="replicate", PolicyDocument=json.dumps(grants))
    _on_cleanup(ctx, 
        _gone_ok("NoSuchEntity")(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="replicate")
        )
    )
    return arn


def _put_replication(ctx, s3, bucket: str, config: dict) -> None:
    """PutBucketReplication, retried while a new role is not yet visible to S3 (bounded)."""
    deadline = time.monotonic() + max(15.0, min(120.0, ctx.time_left() - 300.0))
    delay = 1.0
    for _ in range(10):
        try:
            s3.put_bucket_replication(Bucket=bucket, ReplicationConfiguration=config)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidRequest", "AccessDenied"):
                raise
            if time.monotonic() + delay > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("PutBucketReplication never accepted the new replication role")


def _head(s3, bucket: str, key: str):
    try:
        return s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in _NOT_FOUND:
            return None
        raise


def _until_replicated(ctx, s3, bucket: str, key: str) -> float:
    """Seconds until the source copy of ``key`` reports COMPLETED; FAILED or a timeout raises."""
    start = time.monotonic()
    deadline = start + max(30.0, ctx.time_left() - 240.0)
    while True:
        status = s3.head_object(Bucket=bucket, Key=key).get("ReplicationStatus")
        if status == "COMPLETED":
            return time.monotonic() - start
        assert status in ("PENDING", "COMPLETED"), (
            f"{key!r} reports ReplicationStatus {status!r}, expected PENDING until COMPLETED"
        )
        if time.monotonic() > deadline:
            raise AssertionError(f"{key!r} still reports {status!r} when the wait ran out")
        time.sleep(2.0)


@tags(
    "axis:negative-delivery",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A rule without SseKmsEncryptedObjects Enabled replicates an SSE-S3 object but never an SSE-KMS
    one; once Enabled with a ReplicaKmsKeyID, a new SSE-KMS object arrives encrypted under that key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-config-for-kms-objects.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    key_arn = _new_key(ctx)
    partition = key_arn.split(":")[1]
    source = _versioned_bucket(ctx, s3, "sim2real-repl-kms-src-")
    dest = _versioned_bucket(ctx, s3, "sim2real-repl-kms-dst-")
    role_arn = _role(ctx, partition, source, dest, key_arn)
    # fixed-wait: a new role reaches S3's replication engine a few seconds after IAM accepts it,
    # and an object replicated before then would fail rather than be refused.
    time.sleep(15)

    rule = {
        "ID": "all-objects",
        "Status": "Enabled",
        "Priority": 1,
        "Filter": {},
        "DeleteMarkerReplication": {"Status": "Disabled"},
        "Destination": {"Bucket": f"arn:{partition}:s3:::{dest}"},
    }
    _put_replication(ctx, s3, source, {"Role": role_arn, "Rules": [rule]})

    plain_body = b"sse-s3 replicated payload"
    kms_body = b"sse-kms payload outside the rule's selection"
    s3.put_object(Bucket=source, Key="plain/one.txt", Body=plain_body)
    s3.put_object(Bucket=source, Key="kms/one.txt", Body=kms_body,
                  ServerSideEncryption="aws:kms", SSEKMSKeyId=key_arn)

    kms_head = s3.head_object(Bucket=source, Key="kms/one.txt")
    assert "ReplicationStatus" not in kms_head, (
        f"the SSE-KMS object was marked {kms_head.get('ReplicationStatus')!r} for replication "
        "by a rule without SseKmsEncryptedObjects"
    )
    latency = _until_replicated(ctx, s3, source, "plain/one.txt")
    replica = s3.get_object(Bucket=dest, Key="plain/one.txt")
    assert replica["Body"].read() == plain_body, "the SSE-S3 replica's bytes differ from the source"
    assert replica.get("ReplicationStatus") == "REPLICA", (
        f"the destination copy reports {replica.get('ReplicationStatus')!r}, expected REPLICA"
    )

    window = max(10.0, 3.0 * latency)
    deadline = time.monotonic() + window
    arrived = []
    while time.monotonic() < deadline:
        if _head(s3, dest, "kms/one.txt") is not None:
            arrived.append("kms/one.txt")
            break
        time.sleep(2.0)
    assert arrived == [], f"the SSE-KMS object reached the destination within {window:.0f}s"

    kms_rule = dict(rule)
    kms_rule["SourceSelectionCriteria"] = {"SseKmsEncryptedObjects": {"Status": "Enabled"}}
    kms_rule["Destination"] = {
        "Bucket": f"arn:{partition}:s3:::{dest}",
        "EncryptionConfiguration": {"ReplicaKmsKeyID": key_arn},
    }
    _put_replication(ctx, s3, source, {"Role": role_arn, "Rules": [kms_rule]})
    stored = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"][0]
    assert stored.get("SourceSelectionCriteria") == {
        "SseKmsEncryptedObjects": {"Status": "Enabled"}
    }, f"the stored rule's SourceSelectionCriteria is {stored.get('SourceSelectionCriteria')!r}"

    later_body = b"sse-kms payload under the opted-in rule"
    s3.put_object(Bucket=source, Key="kms/two.txt", Body=later_body,
                  ServerSideEncryption="aws:kms", SSEKMSKeyId=key_arn)
    _until_replicated(ctx, s3, source, "kms/two.txt")
    kms_replica = s3.get_object(Bucket=dest, Key="kms/two.txt")
    assert kms_replica["Body"].read() == later_body, "the SSE-KMS replica's bytes differ"
    assert kms_replica.get("ServerSideEncryption") == "aws:kms", (
        f"the SSE-KMS replica is stored with {kms_replica.get('ServerSideEncryption')!r}"
    )
    assert kms_replica.get("SSEKMSKeyId") == key_arn, (
        "the SSE-KMS replica is not encrypted under the rule's ReplicaKmsKeyID"
    )

    earlier = s3.head_object(Bucket=source, Key="kms/one.txt")
    assert "ReplicationStatus" not in earlier, (
        f"the SSE-KMS object written before the opt-in became {earlier.get('ReplicationStatus')!r}"
    )
    assert _head(s3, dest, "kms/one.txt") is None, (
        "the SSE-KMS object written before the opt-in appeared at the destination"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
