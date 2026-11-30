"""update-object-encryption-key-arn-from-another-region-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-object-encryption-key-arn-from-another-region-rejected"
GROUP = "object-encryption"
SERVICES = ["s3"]

_BODY = b"quarterly ledger, row 1: 1200.00\n"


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
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(status, code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"), err.get("Message")
    raise AssertionError(f"expected UpdateObjectEncryption to be refused, it returned {result!r}")


def _remove_object(s3, bucket: str, key: str) -> None:
    """Delete the object and wait until a read no longer finds it, before its key is retired."""
    s3.delete_object(Bucket=bucket, Key=key)
    s3.get_waiter("object_not_exists").wait(
        Bucket=bucket, Key=key, WaiterConfig={"Delay": 1, "MaxAttempts": 30}
    )


def _foreign_region(region: str) -> str:
    # Only ever written into a refused key ARN; nothing is created there.
    return "us-east-1" if region != "us-east-1" else "us-west-2"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateObjectEncryption naming this account's key under another Region's ARN is refused as
    KMS NotFound and leaves the object on SSE-S3; the key's own ARN then re-encrypts the object.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UpdateObjectEncryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")

    key_arn = kms.create_key(
        Description="sim2real object re-encryption target",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, _teardown(
        lambda: _schedule_key_deletion(kms, KeyId=key_arn, PendingWindowInDays=7), "NotFoundException"
    ))

    bucket = ctx.unique_name("sim2real-uoe-region-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    _on_cleanup(ctx, _teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    key = "ledgers/q3.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=_BODY)
    _on_cleanup(ctx, _teardown(lambda: _remove_object(s3, bucket, key), "NoSuchKey", "NoSuchBucket"))
    before = s3.head_object(Bucket=bucket, Key=key)
    assert before.get("ServerSideEncryption") == "AES256", (
        f"a new object in a bucket with default settings reported {before.get('ServerSideEncryption')!r}"
    )

    other = _foreign_region(ctx.region)
    arn_parts = key_arn.split(":")
    arn_parts[3] = other
    moved_arn = ":".join(arn_parts)
    got = _refusal(lambda: s3.update_object_encryption(
        Bucket=bucket, Key=key, ObjectEncryption={"SSEKMS": {"KMSKeyArn": moved_arn}}
    ))
    assert got == (400, "KMS.NotFoundException", f"Invalid arn {other}"), (
        f"a key ARN naming Region {other!r} was answered {got!r}"
    )

    after_refusal = s3.head_object(Bucket=bucket, Key=key)
    assert after_refusal.get("ServerSideEncryption") == "AES256", (
        f"the refused update changed the object's encryption to "
        f"{after_refusal.get('ServerSideEncryption')!r}"
    )
    assert "SSEKMSKeyId" not in after_refusal, (
        f"the refused update left a KMS key id on the object: {after_refusal.get('SSEKMSKeyId')!r}"
    )
    assert after_refusal["ETag"] == before["ETag"], (
        f"the refused update changed the ETag from {before['ETag']!r} to {after_refusal['ETag']!r}"
    )

    s3.update_object_encryption(
        Bucket=bucket, Key=key, ObjectEncryption={"SSEKMS": {"KMSKeyArn": key_arn}}
    )
    rekeyed = s3.head_object(Bucket=bucket, Key=key)
    assert rekeyed.get("ServerSideEncryption") == "aws:kms", (
        f"the update with the key's own ARN left encryption {rekeyed.get('ServerSideEncryption')!r}"
    )
    assert rekeyed.get("SSEKMSKeyId") == key_arn, (
        f"the object names key id of shape {str(rekeyed.get('SSEKMSKeyId'))[:12]!r}..., "
        "not the key the update named"
    )
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == _BODY, f"the re-encrypted object reads back {body!r}, expected {_BODY!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
