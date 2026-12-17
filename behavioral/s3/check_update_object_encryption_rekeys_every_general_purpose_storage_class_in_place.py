"""update-object-encryption-rekeys-every-general-purpose-storage-class-in-place."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-object-encryption-rekeys-every-general-purpose-storage-class-in-place"
GROUP = "object-encryption"
SERVICES = ["s3", "kms"]

_CLASSES = (
    "STANDARD", "REDUCED_REDUNDANCY", "STANDARD_IA", "ONEZONE_IA", "INTELLIGENT_TIERING",
    "GLACIER_IR", "GLACIER", "DEEP_ARCHIVE",
)
_ARCHIVED = {"GLACIER", "DEEP_ARCHIVE"}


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


def _undo(fn, *gone: str):
    """Run ``fn`` at cleanup; any error but the resource's own not-found codes propagates."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _delete_object(s3, bucket: str, key: str) -> None:
    """Delete one object and wait until a read finds it gone, before its key is retired."""
    s3.delete_object(Bucket=bucket, Key=key)
    s3.get_waiter("object_not_exists").wait(
        Bucket=bucket, Key=key, WaiterConfig={"Delay": 1, "MaxAttempts": 20})


def _delete_bucket(s3, bucket: str) -> None:
    s3.delete_bucket(Bucket=bucket)
    s3.get_waiter("bucket_not_exists").wait(
        Bucket=bucket, WaiterConfig={"Delay": 1, "MaxAttempts": 20})


def _class_of(head: dict) -> str:
    # HeadObject omits x-amz-storage-class for STANDARD objects.
    return head.get("StorageClass", "STANDARD")


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        _schedule_key_deletion(kms, **kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateObjectEncryption moves an SSE-S3 object to SSE-KMS in every general purpose storage
    class, keeping its storage class, ETag, checksum and last-modified time and restoring nothing.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/update-sse-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")

    key_arn = kms.create_key(
        Description="sim2real object re-encryption target",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, _undo(
        lambda: _schedule_key_deletion_checked(kms, KeyId=key_arn, PendingWindowInDays=7),
        "NotFoundException",
    ))

    bucket = ctx.unique_name("sim2real-rekey-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    _on_cleanup(ctx, _undo(lambda: _delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    before = {}
    for cls in _CLASSES:
        key = f"objects/{cls.lower()}.bin"
        body = f"payload stored as {cls}".encode()
        s3.put_object(Bucket=bucket, Key=key, Body=body, StorageClass=cls,
                      ChecksumAlgorithm="SHA256")
        _on_cleanup(ctx, _undo(lambda k=key: _delete_object(s3, bucket, k), "NoSuchKey"))
        head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
        assert head["ServerSideEncryption"] == "AES256", (
            f"{cls}: a new object was encrypted with {head.get('ServerSideEncryption')!r}, "
            f"expected the default 'AES256'"
        )
        assert _class_of(head) == cls, f"{cls}: object stored as {_class_of(head)!r}"
        assert head["ETag"] == f'"{hashlib.md5(body).hexdigest()}"', (
            f"{cls}: ETag {head['ETag']!r} is not the MD5 of the body"
        )
        before[cls] = (key, body, head)

    for cls, (key, _body, _head) in before.items():
        s3.update_object_encryption(
            Bucket=bucket, Key=key, ObjectEncryption={"SSEKMS": {"KMSKeyArn": key_arn}},
        )

    for cls, (key, body, old) in before.items():
        new = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
        assert new.get("ServerSideEncryption") == "aws:kms", (
            f"{cls}: after the update the object reports {new.get('ServerSideEncryption')!r}, "
            f"expected 'aws:kms'"
        )
        assert new.get("SSEKMSKeyId") == key_arn, (
            f"{cls}: object is under a key of shape {str(new.get('SSEKMSKeyId'))[:12]!r}..., "
            f"expected the key the request named"
        )
        assert _class_of(new) == cls, (
            f"{cls}: storage class changed to {_class_of(new)!r} by an encryption update"
        )
        for field in ("ETag", "LastModified", "ChecksumSHA256"):
            assert new.get(field) == old.get(field), (
                f"{cls}: {field} changed from {old.get(field)!r} to {new.get(field)!r}"
            )
        if cls in _ARCHIVED:
            assert "Restore" not in new, (
                f"{cls}: the update started a restore: Restore={new.get('Restore')!r}"
            )
        else:
            read = s3.get_object(Bucket=bucket, Key=key)
            data = read["Body"].read()
            assert data == body, f"{cls}: GetObject returned {data!r}, expected {body!r}"
            assert read.get("SSEKMSKeyId") == key_arn, (
                f"{cls}: GetObject decrypted under a different key than the one requested"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
