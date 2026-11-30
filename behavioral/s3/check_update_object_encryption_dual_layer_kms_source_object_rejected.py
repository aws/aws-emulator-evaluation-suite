"""update-object-encryption-dual-layer-kms-source-object-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-object-encryption-dual-layer-kms-source-object-rejected"
GROUP = "object-encryption"
SERVICES = ["s3"]

_UNSUPPORTED_SOURCE = (
    "InvalidRequest",
    "Source objects with encryption type 'DSSE' are not supported.",
)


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


def _refusal(fn) -> tuple[int, str, str]:
    """(HTTP status, code, message) of the error ``fn`` raises; raises if it succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _retire_key(kms, key_id: str) -> None:
    try:
        _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket, and wait until it is gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    s3.get_waiter("bucket_not_exists").wait(
        Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 30}
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UpdateObjectEncryption refuses a dual-layer SSE-KMS object and leaves its encryption as it
    was, while an SSE-KMS object under the same key is re-keyed with an S3 Bucket Key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/update-sse-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")

    key_meta = kms.create_key(
        Description=f"sim2real {CHECK}",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    kms_arn = key_meta["Arn"]
    _on_cleanup(ctx, lambda arn=kms_arn: _retire_key(kms, arn))

    bucket = ctx.unique_name("sim2real-uoe-dsse-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    _on_cleanup(ctx, lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    payload = b"dual-layer encrypted bytes\n"
    target = {"SSEKMS": {"KMSKeyArn": kms_arn, "BucketKeyEnabled": True}}

    s3.put_object(
        Bucket=bucket, Key="kms.txt", Body=payload,
        ServerSideEncryption="aws:kms", SSEKMSKeyId=kms_arn,
    )
    s3.update_object_encryption(Bucket=bucket, Key="kms.txt", ObjectEncryption=target)
    rekeyed = s3.head_object(Bucket=bucket, Key="kms.txt")
    assert rekeyed.get("BucketKeyEnabled") is True, (
        f"the updated SSE-KMS object reports BucketKeyEnabled {rekeyed.get('BucketKeyEnabled')!r}"
    )
    assert rekeyed.get("ServerSideEncryption") == "aws:kms", (
        f"the updated SSE-KMS object reports ServerSideEncryption "
        f"{rekeyed.get('ServerSideEncryption')!r}, expected 'aws:kms'"
    )

    s3.put_object(
        Bucket=bucket, Key="dsse.txt", Body=payload,
        ServerSideEncryption="aws:kms:dsse", SSEKMSKeyId=kms_arn,
    )
    before = s3.head_object(Bucket=bucket, Key="dsse.txt")
    assert before.get("ServerSideEncryption") == "aws:kms:dsse", (
        f"the DSSE-KMS object reports ServerSideEncryption {before.get('ServerSideEncryption')!r}"
    )

    status, code, message = _refusal(
        lambda: s3.update_object_encryption(Bucket=bucket, Key="dsse.txt", ObjectEncryption=target)
    )
    assert (code, message) == _UNSUPPORTED_SOURCE, (
        f"UpdateObjectEncryption of a DSSE-KMS object was refused with {(code, message)!r}, "
        f"expected {_UNSUPPORTED_SOURCE!r}"
    )
    assert status == 400, f"the refused UpdateObjectEncryption answered HTTP {status!r}, expected 400"

    after = s3.head_object(Bucket=bucket, Key="dsse.txt")
    assert after.get("ServerSideEncryption") == "aws:kms:dsse", (
        f"after the refusal the DSSE-KMS object reports ServerSideEncryption "
        f"{after.get('ServerSideEncryption')!r}, expected 'aws:kms:dsse'"
    )
    assert after.get("SSEKMSKeyId") == before.get("SSEKMSKeyId"), (
        "after the refusal the DSSE-KMS object names a different KMS key than before it"
    )
    assert after.get("BucketKeyEnabled") == before.get("BucketKeyEnabled"), (
        f"after the refusal the DSSE-KMS object reports BucketKeyEnabled "
        f"{after.get('BucketKeyEnabled')!r}, before it {before.get('BucketKeyEnabled')!r}"
    )
    body = s3.get_object(Bucket=bucket, Key="dsse.txt")["Body"].read()
    assert body == payload, f"after the refusal the DSSE-KMS object reads {body!r}, expected {payload!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
