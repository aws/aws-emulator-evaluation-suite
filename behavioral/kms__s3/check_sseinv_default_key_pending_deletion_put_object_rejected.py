"""sseinv-default-key-pending-deletion-put-object-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sseinv-default-key-pending-deletion-put-object-rejected"
GROUP = "default-encryption"
SERVICES = ["kms", "s3"]

_PROPAGATION_DEADLINE_S = 180


@tags("axis:rejection", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once the default's customer key is pending deletion, writes fail KMS.KMSInvalidStateException
    with no object created, even though the bucket's default-encryption rule itself never changed.
    """
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    key = _new_key(ctx, "sim2real sseinv pending deletion")
    bucket = _make_bucket(ctx, ctx.unique_name("sim2real-sseinv-pend-"))
    _set_default(s3, bucket, "aws:kms", key["Arn"])

    # positive control: the key is Enabled, so the write lands under it
    s3.put_object(Bucket=bucket, Key="before.txt", Body=b"before")
    head = s3.head_object(Bucket=bucket, Key="before.txt")
    assert head.get("SSEKMSKeyId") == key["Arn"], f"the control write reported {head!r}"

    kms.schedule_key_deletion(KeyId=key["KeyId"], PendingWindowInDays=7)
    state = kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]["KeyState"]
    assert state == "PendingDeletion", f"the scheduled key reports KeyState={state!r}"

    stored = _default_rule(s3, bucket)["ApplyServerSideEncryptionByDefault"]
    assert stored.get("KMSMasterKeyID") == key["Arn"], f"the S3 rule changed: {stored!r}"
    # KMS key state reaches S3's data path eventually (measured: a write seconds after
    # ScheduleKeyDeletion can still succeed), so probe with a NEW key each round until the
    # refusal arrives, bounded by a deadline. Each accepted probe is a real object and is listed.
    accepted: list[str] = []
    code, message, refused_key = "", "", ""
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while time.monotonic() < deadline:
        probe = f"after-{len(accepted)}.txt"
        try:
            s3.put_object(Bucket=bucket, Key=probe, Body=b"after")
        except ClientError as exc:
            err = exc.response["Error"]
            code, message, refused_key = err["Code"], err.get("Message"), probe
            break
        accepted.append(probe)
        time.sleep(3)
    assert code == "KMS.KMSInvalidStateException", (
        f"a write under a key pending deletion must fail KMS.KMSInvalidStateException within "
        f"{_PROPAGATION_DEADLINE_S}s, got {code!r} after {len(accepted)} accepted probes"
    )
    assert message == f"{key['Arn']} is pending deletion.", (
        f"the refusal's message must be '{key['Arn']} is pending deletion.', got {message!r}"
    )
    listed = _list_keys(s3, bucket)
    assert refused_key not in listed, f"the refused write {refused_key!r} left an object"
    assert listed == sorted(["before.txt"] + accepted), (
        f"the bucket lists {listed!r}, expected the control plus {accepted!r}"
    )


def _make_bucket(ctx, name: str, region: str | None = None) -> str:
    """Create a bucket in `region` (default: the target's) and register its teardown at once."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    kwargs = {"Bucket": name}
    # us-east-1 literal: the one region whose CreateBucket must carry NO LocationConstraint
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _new_key(ctx, description: str) -> dict:
    """A symmetric customer-managed key; its teardown (7-day scheduled deletion) registered at once."""
    kms = ctx.client("kms")
    meta = kms.create_key(
        Description=description,
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]

    def _drop(key_id=meta["KeyId"]) -> None:
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "KMSInvalidStateException":
                try:
                    _key_state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
                except Exception:
                    raise exc
                if _key_state not in ("PendingDeletion", "PendingReplicaDeletion"):
                    raise
            if exc.response["Error"]["Code"] != "KMSInvalidStateException":
                raise

    ctx.on_cleanup(_drop)
    return meta


def _default_rule(s3, bucket: str) -> dict:
    """The bucket's single default-encryption rule, asserting there is exactly one."""
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert len(rules) == 1, f"{bucket} reports {len(rules)} default-encryption rules: {rules!r}"
    return rules[0]


def _set_default(s3, bucket: str, algorithm: str, key_id: str | None = None,
                 bucket_key: bool | None = None) -> None:
    by_default = {"SSEAlgorithm": algorithm}
    if key_id is not None:
        by_default["KMSMasterKeyID"] = key_id
    rule = {"ApplyServerSideEncryptionByDefault": by_default}
    if bucket_key is not None:
        rule["BucketKeyEnabled"] = bucket_key
    s3.put_bucket_encryption(Bucket=bucket,
                             ServerSideEncryptionConfiguration={"Rules": [rule]})


def _list_keys(s3, bucket: str) -> list[str]:
    """Every key, paginated."""
    keys: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
