"""replication-skips-sse-kms-objects-until-opted-in."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-skips-sse-kms-objects-until-opted-in"
GROUP = "replication-encryption"
SERVICES = ["s3"]

# Same-Region replication of a small object usually lands within a minute; the tail is longer.
_REPLICATION_BUDGET_S = 600.0
_ROLE_READY_BUDGET_S = 120.0
_TAG = [{"Key": "sim2real", "Value": "replication-sse-kms"}]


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


def _deadline(ctx, floor_s: float, cap_s: float) -> float:
    """A monotonic deadline under the check's remaining budget, never below a floor."""
    left = ctx.time_left()
    span = cap_s if left is None else max(floor_s, min(cap_s, left - 60.0))
    return time.monotonic() + span


def _head(s3, bucket: str, key: str):
    """HeadObject's answer for ``key``, or None while the object does not exist."""
    try:
        return s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "404":
            return None
        raise


def _replicated(s3, source: str, dest: str, key: str, deadline: float) -> tuple[float, dict]:
    """Wait until ``key`` reaches ``dest`` and its source reports COMPLETED; (seconds, replica)."""
    start = time.monotonic()
    while True:
        status = (_head(s3, source, key) or {}).get("ReplicationStatus")
        assert status != "FAILED", f"replication of {key!r} reported FAILED at the source"
        replica = _head(s3, dest, key)
        if status == "COMPLETED" and replica is not None:
            return time.monotonic() - start, replica
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{key!r} not replicated in time: source status {status!r}, replica {replica!r}"
            )
        time.sleep(2.0)


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every version and delete marker in ``bucket``, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            batch = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
            ]
            if batch:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch}).get("Errors")
                if errors:
                    raise AssertionError(f"versions left behind in teardown: {errors[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_role(iam, role: str) -> None:
    """Delete the role's inline policies and then the role; only NoSuchEntity means gone."""
    try:
        for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=name)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion at the shortest window, after every object using it is gone."""
    try:
        _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _make_bucket(ctx, s3, prefix: str) -> str:
    bucket = ctx.unique_name(prefix)
    create = {"Bucket": bucket}
    # us-east-1 is the one Region that refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    _on_cleanup(ctx, lambda b=bucket: _empty_and_delete(s3, b))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _role_usable(ctx, role_arn: str, source: str) -> None:
    """Assume the new role and list the source bucket with it, so S3 never acts on a role IAM has
    not yet propagated; bounded by attempts and by the check's remaining time."""
    sts = ctx.client("sts")
    deadline = _deadline(ctx, 30.0, _ROLE_READY_BUDGET_S)
    delay = 2.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="ready")["Credentials"]
            as_role = ctx.client(
                "s3",
                creds={
                    "aws_access_key_id": creds["AccessKeyId"],
                    "aws_secret_access_key": creds["SecretAccessKey"],
                    "aws_session_token": creds["SessionToken"],
                },
            )
            as_role.list_objects_v2(Bucket=source, MaxKeys=1)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException"):
                raise
            if attempt == 9 or time.monotonic() + delay > deadline:
                raise AssertionError(f"the replication role never became usable: {exc}") from exc
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


def _rule(dest: str, key_arn: str | None) -> dict:
    rule = {
        "ID": "all-objects",
        "Priority": 1,
        "Status": "Enabled",
        "Filter": {},
        "DeleteMarkerReplication": {"Status": "Disabled"},
        "Destination": {"Bucket": f"arn:aws:s3:::{dest}"},
    }
    if key_arn:
        rule["SourceSelectionCriteria"] = {"SseKmsEncryptedObjects": {"Status": "Enabled"}}
        rule["Destination"]["EncryptionConfiguration"] = {"ReplicaKmsKeyID": key_arn}
    return rule


@tags(
    "axis:negative-delivery",
    "cap:c4",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A replication rule without SseKmsEncryptedObjects skips SSE-KMS objects while it copies an
    SSE-S3 twin; once the rule opts in with a replica key, a new SSE-KMS object is replicated.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-config-for-kms-objects.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    kms = ctx.client("kms")

    key_arn = kms.create_key(
        Description="sim2real replication encryption",
        Tags=[{"TagKey": "sim2real", "TagValue": "replication-sse-kms"}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, lambda k=key_arn: _retire_key(kms, k))

    role = ctx.unique_name("sim2real-repl-kms-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
             "Action": "sts:AssumeRole"},
            {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "sts:AssumeRole"},
        ],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]
    _on_cleanup(ctx, lambda r=role: _drop_role(iam, r))

    dest = _make_bucket(ctx, s3, "sim2real-repl-dst-")
    source = _make_bucket(ctx, s3, "sim2real-repl-src-")

    # Every permission either leg needs is granted before anything replicates.
    iam.put_role_policy(
        RoleName=role,
        PolicyName="replicate",
        PolicyDocument=json.dumps({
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
                {"Effect": "Allow", "Action": ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"],
                 "Resource": key_arn},
            ],
        }),
    )
    _role_usable(ctx, role_arn, source)

    s3.put_bucket_replication(
        Bucket=source,
        ReplicationConfiguration={"Role": role_arn, "Rules": [_rule(dest, None)]},
    )
    deadline = _deadline(ctx, 120.0, _REPLICATION_BUDGET_S)

    s3.put_object(Bucket=source, Key="plain.txt", Body=b"sse-s3 body",
                  ServerSideEncryption="AES256")
    s3.put_object(Bucket=source, Key="sealed-before.txt", Body=b"sse-kms body",
                  ServerSideEncryption="aws:kms", SSEKMSKeyId=key_arn)

    latency, replica = _replicated(s3, source, dest, "plain.txt", deadline)
    assert replica.get("ReplicationStatus") == "REPLICA", (
        f"the destination copy of plain.txt must be a REPLICA; HeadObject said {replica!r}"
    )

    # The SSE-KMS object was written beside the twin that already arrived; hold its absence for
    # three times the twin's latency before judging it skipped.
    window = max(10.0, 3.0 * latency)
    held_until = time.monotonic() + window
    arrivals = []
    while True:
        seen = _head(s3, dest, "sealed-before.txt")
        if seen is not None:
            arrivals.append(seen.get("ReplicationStatus"))
        if time.monotonic() >= held_until:
            break
        time.sleep(5.0)  # poll-interval: a bounded absence window, not a wait for readiness
    assert arrivals == [], (
        f"an SSE-KMS object reached the destination under a rule with no SseKmsEncryptedObjects: "
        f"{arrivals!r}"
    )
    skipped = _head(s3, source, "sealed-before.txt")
    assert skipped.get("ServerSideEncryption") == "aws:kms", f"source object: {skipped!r}"
    assert skipped.get("ReplicationStatus") is None, (
        f"a skipped SSE-KMS object must carry no replication status; it reports "
        f"{skipped.get('ReplicationStatus')!r}"
    )

    s3.put_bucket_replication(
        Bucket=source,
        ReplicationConfiguration={"Role": role_arn, "Rules": [_rule(dest, key_arn)]},
    )
    stored = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"][0]
    assert stored.get("SourceSelectionCriteria") == {
        "SseKmsEncryptedObjects": {"Status": "Enabled"}
    }, f"the opted-in rule reads back as {stored!r}"

    s3.put_object(Bucket=source, Key="sealed-after.txt", Body=b"sse-kms body",
                  ServerSideEncryption="aws:kms", SSEKMSKeyId=key_arn)
    _, sealed = _replicated(s3, source, dest, "sealed-after.txt", deadline)
    assert (sealed.get("ServerSideEncryption"), sealed.get("SSEKMSKeyId")) == ("aws:kms", key_arn), (
        f"the SSE-KMS replica must be encrypted under the replica key; HeadObject said "
        f"{(sealed.get('ServerSideEncryption'), sealed.get('SSEKMSKeyId'))!r}"
    )
    assert _head(s3, dest, "sealed-before.txt") is None, (
        "opting in must not reach back to the SSE-KMS object written before the change"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
