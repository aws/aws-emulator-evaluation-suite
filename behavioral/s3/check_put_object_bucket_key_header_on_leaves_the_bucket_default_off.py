"""put-object-bucket-key-header-on-leaves-the-bucket-default-off."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-bucket-key-header-on-leaves-the-bucket-default-off"
GROUP = "encryption"
SERVICES = ["s3"]


def _undo(fn, *gone_codes: str):
    """A cleanup that calls ``fn``; only the named not-found codes count as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _drain_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket itself."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            out = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
            if out.get("Errors"):
                raise AssertionError(f"objects left behind in the bucket: {out['Errors']!r}")
    s3.delete_bucket(Bucket=bucket)
    s3.get_waiter("bucket_not_exists").wait(Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 30})


def _bucket_default(s3, bucket: str) -> dict:
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert len(rules) == 1, f"expected one default encryption rule, got {rules!r}"
    return rules[0]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PutObject carrying the S3 Bucket Key header turns the Bucket Key on for that object only:
    the bucket's default stays off, and a later header-less SSE-KMS write gets no Bucket Key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/configuring-bucket-key-object.html
    """
    s3 = ctx.client("s3")
    kms = ctx.client("kms")

    key_id = kms.create_key(
        Description="sim2real object-level bucket key header",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    # Registered first so it runs last, once the bucket and its objects are gone.
    ctx.on_cleanup(_undo(lambda k=key_id: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
                         "NotFoundException"))
    arn_shape = (rf"^arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
                 r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    assert re.match(arn_shape, key_id), (
        "CreateKey returned an ARN not shaped as a key in this Region and account")

    bucket = ctx.unique_name("sim2real-bkhdr-on-").lower()
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_undo(lambda b=bucket: _drain_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [{
        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_id},
        "BucketKeyEnabled": False,
    }]})
    before = _bucket_default(s3, bucket)
    assert before.get("BucketKeyEnabled") is False, (
        f"the bucket default was set with the Bucket Key off, read back {before!r}")

    body = b"ledger line written with an object-level bucket key\n"
    put = s3.put_object(Bucket=bucket, Key="with-header.txt", Body=body,
                        ServerSideEncryption="aws:kms", SSEKMSKeyId=key_id, BucketKeyEnabled=True)
    assert put.get("BucketKeyEnabled") is True, (
        f"PutObject with the header on answered BucketKeyEnabled {put.get('BucketKeyEnabled')!r}")

    head = s3.head_object(Bucket=bucket, Key="with-header.txt")
    seen = (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId"), head.get("BucketKeyEnabled"))
    assert seen == ("aws:kms", key_id, True), (
        f"HeadObject of the header-on object reports (sse, key matches, bucket key) = "
        f"({seen[0]!r}, {seen[1] == key_id!r}, {seen[2]!r})")
    read = s3.get_object(Bucket=bucket, Key="with-header.txt")
    assert read["Body"].read() == body, "the Bucket Key object did not read back its own bytes"
    assert read.get("BucketKeyEnabled") is True, (
        f"GetObject of the header-on object reports BucketKeyEnabled {read.get('BucketKeyEnabled')!r}")

    after = _bucket_default(s3, bucket)
    assert after == before, f"the object-level header changed the bucket default: {before!r} -> {after!r}"

    plain = s3.put_object(Bucket=bucket, Key="without-header.txt", Body=b"follows the bucket default\n")
    assert "BucketKeyEnabled" not in plain, (
        f"a header-less write into a Bucket-Key-off bucket answered BucketKeyEnabled "
        f"{plain.get('BucketKeyEnabled')!r}")
    plain_head = s3.head_object(Bucket=bucket, Key="without-header.txt")
    plain_seen = (plain_head.get("ServerSideEncryption"), plain_head.get("SSEKMSKeyId"),
                  plain_head.get("BucketKeyEnabled"))
    assert plain_seen == ("aws:kms", key_id, None), (
        f"the header-less object reports (sse, key matches, bucket key) = "
        f"({plain_seen[0]!r}, {plain_seen[1] == key_id!r}, {plain_seen[2]!r})")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
