"""get-object-rekeyed-glacier-object-still-archived-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-object-rekeyed-glacier-object-still-archived-rejected"
GROUP = "object-encryption"
SERVICES = ["s3", "kms"]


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


def _cleanup(fn, *absent: str):
    """Cleanup wrapper: tolerate only the resource's own absent codes, raise anything else."""

    def act() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return act


def _remove_object(s3, bucket: str, key: str) -> None:
    s3.delete_object(Bucket=bucket, Key=key)
    s3.get_waiter("object_not_exists").wait(
        Bucket=bucket, Key=key, WaiterConfig={"Delay": 1, "MaxAttempts": 20})


def _remove_bucket(s3, bucket: str) -> None:
    s3.delete_bucket(Bucket=bucket)
    s3.get_waiter("bucket_not_exists").wait(
        Bucket=bucket, WaiterConfig={"Delay": 1, "MaxAttempts": 20})


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Re-keying an archived S3 Glacier Flexible Retrieval object to SSE-KMS restores nothing:
    GetObject is still refused for its storage class, while a Glacier Instant Retrieval twin reads.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/update-sse-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")

    key_arn = kms.create_key(
        Description="sim2real archived object re-key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, _cleanup(
        lambda: _schedule_key_deletion_checked(kms, KeyId=key_arn, PendingWindowInDays=7),
        "NotFoundException",
    ))

    bucket = ctx.unique_name("sim2real-archrekey-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    _on_cleanup(ctx, _cleanup(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    objects = {"GLACIER_IR": "instant.txt", "GLACIER": "archived.txt"}
    for cls, key in objects.items():
        s3.put_object(Bucket=bucket, Key=key, Body=f"{cls} bytes".encode(), StorageClass=cls)
        _on_cleanup(ctx, _cleanup(lambda k=key: _remove_object(s3, bucket, k), "NoSuchKey"))
        s3.update_object_encryption(
            Bucket=bucket, Key=key, ObjectEncryption={"SSEKMS": {"KMSKeyArn": key_arn}},
        )
        head = s3.head_object(Bucket=bucket, Key=key)
        assert head.get("SSEKMSKeyId") == key_arn and head.get("StorageClass") == cls, (
            f"{key}: after the update encryption={head.get('ServerSideEncryption')!r} "
            f"class={head.get('StorageClass')!r}, expected aws:kms under the requested key in {cls}"
        )

    control = s3.get_object(Bucket=bucket, Key=objects["GLACIER_IR"])["Body"].read()
    assert control == b"GLACIER_IR bytes", (
        f"the Glacier Instant Retrieval twin read back {control!r} after its re-key"
    )

    got = _refusal(lambda: s3.get_object(Bucket=bucket, Key=objects["GLACIER"]))
    assert got == ("InvalidObjectState", "The operation is not valid for the object's storage class"), (
        f"GetObject of the re-keyed archived object answered {got!r}"
    )

    after = s3.head_object(Bucket=bucket, Key=objects["GLACIER"])
    assert "Restore" not in after and after.get("StorageClass") == "GLACIER", (
        f"the archived object shows Restore={after.get('Restore')!r} "
        f"class={after.get('StorageClass')!r}; the re-key must neither restore nor move it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
