"""update-object-encryption-dsse-kms-source-object-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-object-encryption-dsse-kms-source-object-rejected"
GROUP = "object-encryption"
SERVICES = ["s3"]

_DSSE_SOURCE = "Source objects with encryption type 'DSSE' are not supported."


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


def _on_cleanup_raise_unless(remove, *missing: str):
    """Cleanup callable for ``remove``; only the listed not-found codes are swallowed."""

    def cleanup() -> None:
        try:
            remove()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return cleanup


def _rejection(action):
    """``(status, code, message)`` ``action`` is refused with; raises when it is accepted."""
    try:
        outcome = action()
    except ClientError as exc:
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
    raise AssertionError(f"re-encrypting a DSSE-KMS object was accepted: {outcome!r}")


def _delete_and_confirm(s3, bucket: str, key: str) -> None:
    """Delete ``key`` and wait for a head to stop finding it."""
    s3.delete_object(Bucket=bucket, Key=key)
    s3.get_waiter("object_not_exists").wait(
        Bucket=bucket, Key=key, WaiterConfig={"Delay": 1, "MaxAttempts": 30}
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateObjectEncryption refuses a DSSE-KMS source object with InvalidRequest and leaves it on
    DSSE-KMS, while an SSE-KMS object under the same key is re-encrypted to the second key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UpdateObjectEncryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")

    keys = []
    for role in ("source", "target"):
        arn = kms.create_key(
            Description=f"sim2real {role} key for an encryption update",
            Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        )["KeyMetadata"]["Arn"]
        _on_cleanup(ctx, _on_cleanup_raise_unless(
            lambda a=arn: _schedule_key_deletion(kms, KeyId=a, PendingWindowInDays=7),
            "NotFoundException",
        ))
        keys.append(arn)
    source_key, target_key = keys

    bucket = ctx.unique_name("sim2real-uoe-dsse-")
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    _on_cleanup(ctx, _on_cleanup_raise_unless(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    layered, single = "vault/dual-layer.bin", "vault/single-layer.bin"
    s3.put_object(Bucket=bucket, Key=layered, Body=b"two layers of encryption\n",
                  ServerSideEncryption="aws:kms:dsse", SSEKMSKeyId=source_key)
    _on_cleanup(ctx, _on_cleanup_raise_unless(
        lambda: _delete_and_confirm(s3, bucket, layered), "NoSuchKey", "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key=single, Body=b"one layer of encryption\n",
                  ServerSideEncryption="aws:kms", SSEKMSKeyId=source_key)
    _on_cleanup(ctx, _on_cleanup_raise_unless(
        lambda: _delete_and_confirm(s3, bucket, single), "NoSuchKey", "NoSuchBucket"))

    refused = _rejection(lambda: s3.update_object_encryption(
        Bucket=bucket, Key=layered, ObjectEncryption={"SSEKMS": {"KMSKeyArn": target_key}}
    ))
    assert refused == (400, "InvalidRequest", _DSSE_SOURCE), (
        f"re-encrypting a DSSE-KMS object was answered {refused!r}"
    )
    still = s3.head_object(Bucket=bucket, Key=layered)
    assert still.get("ServerSideEncryption") == "aws:kms:dsse", (
        f"the refused object now reports {still.get('ServerSideEncryption')!r}, not aws:kms:dsse"
    )
    assert still.get("SSEKMSKeyId") == source_key, (
        "the refused object no longer names the key it was written with"
    )

    s3.update_object_encryption(
        Bucket=bucket, Key=single, ObjectEncryption={"SSEKMS": {"KMSKeyArn": target_key}}
    )
    moved = s3.get_object(Bucket=bucket, Key=single)
    assert (moved.get("ServerSideEncryption"), moved.get("SSEKMSKeyId")) == ("aws:kms", target_key), (
        f"the SSE-KMS object is served with {moved.get('ServerSideEncryption')!r} under "
        f"{'the target key' if moved.get('SSEKMSKeyId') == target_key else 'another key'}"
    )
    assert moved["Body"].read() == b"one layer of encryption\n", "the re-encrypted bytes changed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
