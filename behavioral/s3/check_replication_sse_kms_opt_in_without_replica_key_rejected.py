"""replication-sse-kms-opt-in-without-replica-key-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-sse-kms-opt-in-without-replica-key-rejected"
GROUP = "replication-encryption-rejected"
SERVICES = ["s3"]

_MISSING_REPLICA_KEY = (
    "ReplicaKmsKeyID or UseSourceMultiRegionKey must be specified in EncryptionConfiguration "
    "when SseKmsEncryptedObjects is enabled."
)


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


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _clear_bucket(s3, bucket: str) -> None:
    """Delete every version in ``bucket`` and then the bucket; only NoSuchBucket means gone."""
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


def _remove_role(iam, role: str) -> None:
    """Delete the role's inline policies and then the role; only NoSuchEntity means gone."""
    try:
        for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=name)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion at the shortest window, once nothing refers to it."""
    try:
        _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _versioned_bucket(ctx, s3, prefix: str) -> str:
    bucket = ctx.unique_name(prefix)
    create = {"Bucket": bucket}
    # us-east-1 is the one Region that refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    _on_cleanup(ctx, lambda b=bucket: _clear_bucket(s3, b))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _sealed_rule(dest: str, replica_key: str | None) -> dict:
    destination = {"Bucket": f"arn:aws:s3:::{dest}"}
    if replica_key:
        destination["EncryptionConfiguration"] = {"ReplicaKmsKeyID": replica_key}
    return {
        "ID": "sealed-objects",
        "Priority": 1,
        "Status": "Enabled",
        "Filter": {"Prefix": "sealed/"},
        "DeleteMarkerReplication": {"Status": "Disabled"},
        "SourceSelectionCriteria": {"SseKmsEncryptedObjects": {"Status": "Enabled"}},
        "Destination": destination,
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A replication rule that opts in to SSE-KMS objects with no ReplicaKmsKeyID is refused, and
    the stored configuration is unchanged; the same rule naming a replica key is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-config-for-kms-objects.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    kms = ctx.client("kms")

    key_arn = kms.create_key(
        Description="sim2real replica key",
        Tags=[{"TagKey": "sim2real", "TagValue": "replica-key-rejected"}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, lambda k=key_arn: _retire_key(kms, k))

    role = ctx.unique_name("sim2real-repl-nokey-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": "replica-key-rejected"}],
    )["Role"]["Arn"]
    _on_cleanup(ctx, lambda r=role: _remove_role(iam, r))

    dest = _versioned_bucket(ctx, s3, "sim2real-rk-dst-")
    source = _versioned_bucket(ctx, s3, "sim2real-rk-src-")
    iam.put_role_policy(
        RoleName=role,
        PolicyName="replicate-sealed",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
                 "Resource": f"arn:aws:s3:::{source}"},
                {"Effect": "Allow",
                 "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                            "s3:GetObjectVersionTagging"],
                 "Resource": f"arn:aws:s3:::{source}/*"},
                {"Effect": "Allow", "Action": ["s3:ReplicateObject", "s3:ReplicateTags"],
                 "Resource": f"arn:aws:s3:::{dest}/*"},
                {"Effect": "Allow", "Action": ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"],
                 "Resource": key_arn},
            ],
        }),
    )

    s3.put_bucket_replication(
        Bucket=source,
        ReplicationConfiguration={"Role": role_arn, "Rules": [_sealed_rule(dest, key_arn)]},
    )
    stored = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]
    assert stored["Rules"][0]["Destination"].get("EncryptionConfiguration") == {
        "ReplicaKmsKeyID": key_arn
    }, f"the rule naming a replica key must read back with it; read {stored['Rules']!r}"

    got = _refusal(
        lambda: s3.put_bucket_replication(
            Bucket=source,
            ReplicationConfiguration={"Role": role_arn, "Rules": [_sealed_rule(dest, None)]},
        )
    )
    assert got == ("InvalidRequest", _MISSING_REPLICA_KEY), (
        f"opting in to SSE-KMS objects with no replica key must be refused "
        f"('InvalidRequest', {_MISSING_REPLICA_KEY!r}); got {got!r}"
    )
    after = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]
    assert after == stored, f"the refused rule replaced the stored configuration: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
