"""put-object-bucket-key-header-off-leaves-the-bucket-default-on."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-bucket-key-header-off-leaves-the-bucket-default-on"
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


def _encryption_of(s3, bucket: str, key: str) -> tuple:
    head = s3.head_object(Bucket=bucket, Key=key)
    return head.get("ServerSideEncryption"), head.get("SSEKMSKeyId"), head.get("BucketKeyEnabled")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """In a bucket whose SSE-KMS default turns the S3 Bucket Key on, a PutObject with the header
    false writes that one object without a Bucket Key; the default and later writes keep it on.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/configuring-bucket-key-object.html
    """
    s3 = ctx.client("s3")
    kms = ctx.client("kms")

    key_arn = kms.create_key(
        Description="sim2real bucket key default opted out per object",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    # Registered before the bucket so LIFO schedules the key only after the bucket is deleted.
    ctx.on_cleanup(_undo(lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
                         "NotFoundException"))
    arn_shape = (rf"^arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
                 r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    assert re.match(arn_shape, key_arn), (
        "CreateKey returned an ARN not shaped as a key in this Region and account")

    bucket = ctx.unique_name("sim2real-bkhdr-off-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_undo(lambda b=bucket: _drain_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    default_rule = {
        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_arn},
        "BucketKeyEnabled": True,
    }
    s3.put_bucket_encryption(Bucket=bucket,
                             ServerSideEncryptionConfiguration={"Rules": [default_rule]})
    configured = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert [r.get("BucketKeyEnabled") for r in configured] == [True], (
        f"the bucket default was set with the Bucket Key on, read back {configured!r}")

    opted_out = b"one object kept off the bucket key\n"
    put = s3.put_object(Bucket=bucket, Key="opted-out.bin", Body=opted_out, BucketKeyEnabled=False)
    assert put.get("ServerSideEncryption") == "aws:kms", (
        f"the opted-out write was encrypted with {put.get('ServerSideEncryption')!r}, not the KMS default")
    assert "BucketKeyEnabled" not in put, (
        f"PutObject with the header false answered BucketKeyEnabled {put.get('BucketKeyEnabled')!r}")
    state = _encryption_of(s3, bucket, "opted-out.bin")
    assert state == ("aws:kms", key_arn, None), (
        f"the opted-out object reports (sse, key matches, bucket key) = "
        f"({state[0]!r}, {state[1] == key_arn!r}, {state[2]!r})")
    fetched = s3.get_object(Bucket=bucket, Key="opted-out.bin")["Body"].read()
    assert fetched == opted_out, f"the opted-out object read back {len(fetched)} bytes, not its own"

    still = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert still == configured, (
        f"a per-object header false rewrote the bucket default: {configured!r} -> {still!r}")

    follower = s3.put_object(Bucket=bucket, Key="follows-default.bin", Body=b"default applies\n")
    assert follower.get("BucketKeyEnabled") is True, (
        f"a header-less write after the opt-out answered BucketKeyEnabled "
        f"{follower.get('BucketKeyEnabled')!r}, not the bucket default")
    follower_state = _encryption_of(s3, bucket, "follows-default.bin")
    assert follower_state == ("aws:kms", key_arn, True), (
        f"the header-less object reports (sse, key matches, bucket key) = "
        f"({follower_state[0]!r}, {follower_state[1] == key_arn!r}, {follower_state[2]!r})")

    first_again = _encryption_of(s3, bucket, "opted-out.bin")
    assert first_again == state, (
        f"a later write changed the opted-out object's encryption from {state!r} to {first_again!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
