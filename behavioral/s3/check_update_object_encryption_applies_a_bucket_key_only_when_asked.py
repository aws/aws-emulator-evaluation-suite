"""update-object-encryption-applies-a-bucket-key-only-when-asked."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-object-encryption-applies-a-bucket-key-only-when-asked"
GROUP = "object-encryption"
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


def _key_for(ctx, kms) -> str:
    """Create the KMS key both objects end up under; deletion is scheduled after the bucket."""
    arn = kms.create_key(
        Description="sim2real key for bucket-key re-encryption",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, lambda: _schedule_key_deletion(kms, KeyId=arn, PendingWindowInDays=7))
    return arn


def _tear_down_bucket(s3, bucket: str) -> None:
    """Empty and delete the bucket; NoSuchBucket is the only answer treated as already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            batch = [{"Key": x["Key"], "VersionId": x["VersionId"]}
                     for x in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if batch:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
        # The key is scheduled for deletion next, so wait until the bucket is really gone.
        s3.get_waiter("bucket_not_exists").wait(
            Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _encryption(head: dict) -> tuple:
    """(algorithm, bucket-key flag) as HeadObject reports them; an absent flag reads as False."""
    return head.get("ServerSideEncryption"), bool(head.get("BucketKeyEnabled", False))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UpdateObjectEncryption with BucketKeyEnabled true puts an SSE-KMS object under an S3 Bucket
    Key; omitting the flag re-encrypts an SSE-S3 object to SSE-KMS without one, its default.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/update-sse-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    key_arn = _key_for(ctx, kms)

    bucket = ctx.unique_name("sim2real-uoe-bkey-")
    req = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    _on_cleanup(ctx, lambda: _tear_down_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    asked_body = b"re-keyed with a bucket key"
    s3.put_object(Bucket=bucket, Key="asked.txt", Body=asked_body,
                  ServerSideEncryption="aws:kms", SSEKMSKeyId=key_arn, BucketKeyEnabled=False)
    start = s3.head_object(Bucket=bucket, Key="asked.txt")
    assert _encryption(start) == ("aws:kms", False), (
        f"the SSE-KMS object starts as {_encryption(start)!r}, expected ('aws:kms', False)"
    )

    s3.update_object_encryption(
        Bucket=bucket, Key="asked.txt",
        ObjectEncryption={"SSEKMS": {"KMSKeyArn": key_arn, "BucketKeyEnabled": True}},
    )
    asked = s3.head_object(Bucket=bucket, Key="asked.txt")
    assert _encryption(asked) == ("aws:kms", True), (
        f"BucketKeyEnabled=true left the object at {_encryption(asked)!r}, expected ('aws:kms', True)"
    )
    assert asked.get("SSEKMSKeyId") == key_arn, "the bucket-keyed object is no longer on its key"
    assert asked["ETag"] == start["ETag"], f"ETag changed {start['ETag']!r} -> {asked['ETag']!r}"
    got = s3.get_object(Bucket=bucket, Key="asked.txt")
    assert bool(got.get("BucketKeyEnabled")) is True, (
        f"GetObject reports BucketKeyEnabled={got.get('BucketKeyEnabled')!r}, expected True"
    )
    read = got["Body"].read()
    assert read == asked_body, f"the bucket-keyed object reads back {read!r}"

    # The flag defaults to false: the same request without it gives SSE-KMS and no bucket key.
    plain_body = b"re-keyed without a bucket key"
    s3.put_object(Bucket=bucket, Key="unasked.txt", Body=plain_body)
    s3.update_object_encryption(Bucket=bucket, Key="unasked.txt",
                                ObjectEncryption={"SSEKMS": {"KMSKeyArn": key_arn}})
    unasked = s3.head_object(Bucket=bucket, Key="unasked.txt")
    assert _encryption(unasked) == ("aws:kms", False), (
        f"omitting BucketKeyEnabled gave {_encryption(unasked)!r}, expected ('aws:kms', False)"
    )
    assert unasked.get("SSEKMSKeyId") == key_arn, "the object is not on the requested key"
    read = s3.get_object(Bucket=bucket, Key="unasked.txt")["Body"].read()
    assert read == plain_body, f"the re-encrypted object reads back {read!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
