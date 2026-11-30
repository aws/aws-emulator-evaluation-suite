"""sseinv-copy-out-of-an-sse-kms-bucket-reencrypts-under-the-destination-rule."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "sseinv-copy-out-of-an-sse-kms-bucket-reencrypts-under-the-destination-rule"
GROUP = "default-encryption"
SERVICES = ["kms", "s3"]


@tags("axis:happy-path", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """CopyObject out of an SSE-KMS bucket re-encrypts under the destination's SSE-S3 default (no
    key id) with bytes intact, and an explicit SSE-KMS header naming a customer key overrides it.
    """
    s3 = ctx.client("s3")
    tok = ctx.unique_name("sim2real-sseinv-copy-")
    src = _make_bucket(ctx, f"{tok}-kms")
    dst = _make_bucket(ctx, f"{tok}-aes")
    key = _new_key(ctx, "sim2real sseinv copy destination")
    _set_default(s3, src, "aws:kms")
    body = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"
    s3.put_object(Bucket=src, Key="sample.csv", Body=body)
    src_head = s3.head_object(Bucket=src, Key="sample.csv")
    assert src_head.get("ServerSideEncryption") == "aws:kms", f"source: {src_head!r}"

    copied = s3.copy_object(Bucket=dst, Key="plain.csv",
                            CopySource={"Bucket": src, "Key": "sample.csv"})
    assert copied.get("ServerSideEncryption") == "AES256", (
        f"a copy into an SSE-S3 bucket must report AES256, got {copied!r}"
    )
    plain = s3.head_object(Bucket=dst, Key="plain.csv")
    assert plain.get("ServerSideEncryption") == "AES256" and "SSEKMSKeyId" not in plain, (
        f"the copy must carry the destination's SSE-S3 encryption and no key id, got {plain!r}"
    )
    plain_body = s3.get_object(Bucket=dst, Key="plain.csv")["Body"].read()
    assert plain_body == body, f"plain.csv read back {plain_body!r}"

    s3.copy_object(Bucket=dst, Key="cmk.csv", CopySource={"Bucket": src, "Key": "sample.csv"},
                   ServerSideEncryption="aws:kms", SSEKMSKeyId=key["Arn"])
    cmk = s3.head_object(Bucket=dst, Key="cmk.csv")
    assert cmk.get("ServerSideEncryption") == "aws:kms", f"cmk.csv: {cmk!r}"
    assert cmk.get("SSEKMSKeyId") == key["Arn"], (
        f"the explicit header named {key['Arn']!r}, the copy names {cmk.get('SSEKMSKeyId')!r}"
    )
    assert cmk.get("SSEKMSKeyId") != src_head.get("SSEKMSKeyId"), (
        f"the copy must not keep the source key {src_head.get('SSEKMSKeyId')!r}"
    )
    cmk_body = s3.get_object(Bucket=dst, Key="cmk.csv")["Body"].read()
    assert cmk_body == body, f"cmk.csv read back {cmk_body!r}"
    listed = _list_keys(s3, dst)
    assert listed == ["cmk.csv", "plain.csv"], f"the destination lists {listed!r}"


def _make_bucket(ctx, name: str, region: str | None = None) -> str:
    """Create a bucket in `region` (default: the target's) and register its teardown at once."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    kwargs = {"Bucket": name}
    # us-east-1 is the one region whose CreateBucket must carry NO LocationConstraint.
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; a failure raises."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def _new_key(ctx, description: str) -> dict:
    """A symmetric customer-managed key; its teardown (7-day scheduled deletion) registered at once."""
    kms = ctx.client("kms")
    meta = kms.create_key(Description=description)["KeyMetadata"]

    def _drop(key_id=meta["KeyId"]) -> None:
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except Exception as exc:  # noqa: BLE001 - already pending deletion is fine
            if "pending deletion" not in str(exc).lower():
                raise

    ctx.on_cleanup(_drop)
    return meta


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
    keys: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
