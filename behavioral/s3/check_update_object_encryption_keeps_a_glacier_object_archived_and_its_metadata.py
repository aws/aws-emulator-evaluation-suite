"""update-object-encryption-keeps-a-glacier-object-archived-and-its-metadata."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-object-encryption-keeps-a-glacier-object-archived-and-its-metadata"
GROUP = "object-encryption"
SERVICES = ["s3"]

_ARCHIVED = ("InvalidObjectState", "The operation is not valid for the object's storage class")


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


def _new_key(ctx, kms) -> str:
    """The SSE-KMS destination key; its deletion is scheduled after the archived object is gone."""
    arn = kms.create_key(
        Description="sim2real key for re-encrypting an archived object",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, lambda: _schedule_key_deletion(kms, KeyId=arn, PendingWindowInDays=7))
    return arn


def _remove_bucket(s3, bucket: str) -> None:
    """Delete the bucket's objects and versions, then the bucket; other failures raise."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            items = [{"Key": i["Key"], "VersionId": i["VersionId"]}
                     for i in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if items:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": items, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
        # The key is scheduled for deletion next, so wait until the bucket is really gone.
        s3.get_waiter("bucket_not_exists").wait(
            Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _failure(call) -> tuple:
    """(code, message) ``call`` raises; a success raises AssertionError."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"an archived object was readable without a restore: {resp!r}")


def _view(head: dict) -> dict:
    """The properties UpdateObjectEncryption must carry over unchanged."""
    return {
        "StorageClass": head.get("StorageClass"),
        "ETag": head.get("ETag"),
        "LastModified": head.get("LastModified"),
        "ContentLength": head.get("ContentLength"),
        "ChecksumCRC32": head.get("ChecksumCRC32"),
        "Restore": head.get("Restore"),
    }


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Re-encrypting a GLACIER object to SSE-KMS restores nothing: it stays archived and unreadable,
    with its storage class, ETag, Last-Modified, size and checksum unchanged.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UpdateObjectEncryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    key_arn = _new_key(ctx, kms)

    bucket = ctx.unique_name("sim2real-uoe-arch-")
    make = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        make["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**make)
    _on_cleanup(ctx, lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "cold.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=b"archived payload", StorageClass="GLACIER",
                  ChecksumAlgorithm="CRC32")
    before = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    assert before.get("ServerSideEncryption") == "AES256", (
        f"the archived object starts as {before.get('ServerSideEncryption')!r}, expected AES256"
    )
    expected = _view(before)
    assert expected["StorageClass"] == "GLACIER" and expected["Restore"] is None, (
        f"the object did not start archived and unrestored: {expected!r}"
    )
    assert expected["ChecksumCRC32"], f"the object stored no CRC32 checksum: {expected!r}"

    s3.update_object_encryption(Bucket=bucket, Key=key,
                                ObjectEncryption={"SSEKMS": {"KMSKeyArn": key_arn}})

    after = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    assert after.get("ServerSideEncryption") == "aws:kms", (
        f"the archived object reports {after.get('ServerSideEncryption')!r}, expected aws:kms"
    )
    assert after.get("SSEKMSKeyId") == key_arn, "the archived object is not on the requested key"
    assert _view(after) == expected, (
        f"re-encryption changed preserved properties: before {expected!r}, after {_view(after)!r}"
    )

    # Still archived: no data was restored, so a read is refused as before.
    got = _failure(lambda: s3.get_object(Bucket=bucket, Key=key))
    assert got == _ARCHIVED, f"GetObject on the re-encrypted archive gave {got!r}, expected {_ARCHIVED!r}"
    listed = [o for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
              for o in page.get("Contents", []) if o["Key"] == key]
    assert [o["StorageClass"] for o in listed] == ["GLACIER"], (
        f"the listing shows {[o['StorageClass'] for o in listed]!r} for the object, expected ['GLACIER']"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
