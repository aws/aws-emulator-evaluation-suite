"""copy-object-onto-itself-toggles-the-bucket-key-of-an-existing-object."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-onto-itself-toggles-the-bucket-key-of-an-existing-object"
GROUP = "server-side-encryption"
SERVICES = ["s3"]

_TAG = {"Key": "sim2real", "Value": "copy-bucket-key"}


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


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object, then the bucket; raises on anything left."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors", [])
            if errors:
                raise RuntimeError(f"{len(errors)} object(s) not deleted: {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _sse(s3, bucket: str, key: str) -> tuple:
    head = s3.head_object(Bucket=bucket, Key=key)
    return head.get("ServerSideEncryption"), head.get("SSEKMSKeyId"), head.get("BucketKeyEnabled")


def _digest(s3, bucket: str, key: str) -> str:
    return hashlib.sha256(s3.get_object(Bucket=bucket, Key=key)["Body"].read()).hexdigest()


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Copying an SSE-KMS object onto itself with the bucket-key header turns its S3 Bucket Key on,
    and back off, keeping its bytes and leaving the bucket's own default encryption as it was.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/configuring-bucket-key-object.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")

    meta = kms.create_key(
        Description=ctx.unique_name("sim2real-copy-bucket-key-"),
        Tags=[{"TagKey": _TAG["Key"], "TagValue": _TAG["Value"]}],
    )["KeyMetadata"]
    key_id, key_arn = meta["KeyId"], meta["Arn"]
    _on_cleanup(ctx, _teardown(
        lambda: _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7),
        "NotFoundException",
    ))

    bucket = ctx.unique_name("sim2real-copy-bk-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    _on_cleanup(ctx, _teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    default_before = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]

    obj = "ledger/quarter.csv"
    body = b"id,amount\n" + b"".join(f"{i},{i * 3}\n".encode() for i in range(400))
    want_digest = hashlib.sha256(body).hexdigest()
    sse = {"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": key_arn}
    s3.put_object(Bucket=bucket, Key=obj, Body=body, BucketKeyEnabled=False, **sse)
    written = _sse(s3, bucket, obj)
    assert written == ("aws:kms", key_arn, None), (
        f"the object written without a bucket key reports SSE {written[0]!r}, "
        f"BucketKeyEnabled {written[2]!r}"
    )

    source = {"Bucket": bucket, "Key": obj}
    on = s3.copy_object(Bucket=bucket, Key=obj, CopySource=source, BucketKeyEnabled=True, **sse)
    assert on.get("BucketKeyEnabled") is True, (
        f"the self-copy with the header on reported BucketKeyEnabled {on.get('BucketKeyEnabled')!r}"
    )
    after_on = _sse(s3, bucket, obj)
    assert after_on[0] == "aws:kms" and after_on[2] is True, (
        f"after the self-copy HeadObject reports SSE {after_on[0]!r}, BucketKeyEnabled {after_on[2]!r}"
    )
    assert after_on[1] == key_arn, "the self-copy changed the object's KMS key"
    assert _digest(s3, bucket, obj) == want_digest, "the self-copy changed the object's bytes"

    off = s3.copy_object(Bucket=bucket, Key=obj, CopySource=source, BucketKeyEnabled=False, **sse)
    assert off.get("BucketKeyEnabled") is None, (
        f"the self-copy with the header off reported BucketKeyEnabled {off.get('BucketKeyEnabled')!r}"
    )
    after_off = _sse(s3, bucket, obj)
    assert after_off == ("aws:kms", key_arn, None), (
        f"after the second self-copy HeadObject reports SSE {after_off[0]!r}, "
        f"BucketKeyEnabled {after_off[2]!r}"
    )
    assert _digest(s3, bucket, obj) == want_digest, "the second self-copy changed the object's bytes"

    default_after = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]
    assert default_after == default_before, (
        f"object-level copies changed the bucket default from {default_before!r} to {default_after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
