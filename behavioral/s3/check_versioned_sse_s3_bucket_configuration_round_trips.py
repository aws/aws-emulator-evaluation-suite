"""versioned-sse-s3-bucket-configuration-round-trips."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "versioned-sse-s3-bucket-configuration-round-trips"
GROUP = "estate-configuration"
SERVICES = ["s3"]

_KEY = "documents/sample.txt"
_BODY = b"Hello world!!."


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """BucketKeyEnabled round-trips on a plain AES256 default-encryption rule, set independently of
    SSEAlgorithm, yet never surfaces on an object written under that default -- only AES256 does.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-key.html
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    valid_default = {"SSEAlgorithm": "AES256"}
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": valid_default}]})
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert rules == [{
        "ApplyServerSideEncryptionByDefault": valid_default,
        "BucketKeyEnabled": False,
        "BlockedEncryptionTypes": {"EncryptionType": ["SSE-C"]},
    }], (
        f"a plain AES256 rule must read back with no KMS key, BucketKeyEnabled=False and SSE-C "
        f"blocked; got {rules!r}"
    )

    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [
        {"ApplyServerSideEncryptionByDefault": valid_default, "BucketKeyEnabled": True}]})
    keyed = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert keyed == [{
        "ApplyServerSideEncryptionByDefault": valid_default,
        "BucketKeyEnabled": True,
        "BlockedEncryptionTypes": {"EncryptionType": ["SSE-C"]},
    }], f"BucketKeyEnabled must be independently settable on an AES256 rule; got {keyed!r}"

    put = s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY)
    assert put.get("ServerSideEncryption") == "AES256", (
        f"the bucket default must apply to a put that names no encryption; got "
        f"{put.get('ServerSideEncryption')!r}"
    )
    assert put.get("VersionId") not in (None, "null"), (
        f"a put on a versioning-enabled bucket must mint a real VersionId; got {put.get('VersionId')!r}"
    )
    assert "BucketKeyEnabled" not in put and "SSEKMSKeyId" not in put, (
        f"PutObject must not surface the bucket-key flag or a KMS key id for an AES256 write; "
        f"got {put!r}"
    )
    head = s3.head_object(Bucket=bucket, Key=_KEY)
    assert head.get("ServerSideEncryption") == "AES256", (
        f"HeadObject reports ServerSideEncryption={head.get('ServerSideEncryption')!r}"
    )
    assert head.get("VersionId") == put["VersionId"], (
        f"HeadObject reports version {head.get('VersionId')!r}, the put minted {put['VersionId']!r}"
    )
    assert "BucketKeyEnabled" not in head and "SSEKMSKeyId" not in head, (
        f"HeadObject must not surface the bucket-key flag or a KMS key id for an AES256 write; "
        f"got {head!r}"
    )


def _bucket(ctx, s3, prefix: str = "sim2real-scn-subdir-") -> str:
    """A fresh bucket under a sim2real name; its teardown is registered before anything is seeded."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    return name


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete the bucket policy, every object VERSION and delete marker, then the bucket.

    The bucket is versioned, so a bucket holding only noncurrent versions still refuses
    DeleteBucket with BucketNotEmpty.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucketPolicy", "NoSuchBucket"):
            raise
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
