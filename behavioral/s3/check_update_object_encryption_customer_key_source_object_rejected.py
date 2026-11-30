"""update-object-encryption-customer-key-source-object-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-object-encryption-customer-key-source-object-rejected"
GROUP = "object-encryption"
SERVICES = ["s3"]

_UNSUPPORTED_SOURCE = (
    "InvalidRequest",
    "Source objects with encryption type 'SSE-C' are not supported.",
)
_KEY_REQUIRED = (
    "InvalidRequest",
    "The object was stored using a form of Server Side Encryption. The correct parameters must "
    "be provided to retrieve the object.",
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
    """UpdateObjectEncryption refuses an object stored under a customer-provided key and leaves it
    readable only under that key, while the same request re-keys an SSE-S3 object to SSE-KMS.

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

    bucket = ctx.unique_name("sim2real-uoe-ssec-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    _on_cleanup(ctx, lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    # New general purpose buckets block SSE-C uploads until the bucket allows them.
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={"Rules": [{
            "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
            "BlockedEncryptionTypes": {"EncryptionType": ["NONE"]},
        }]},
    )

    payload = b"object whose encryption is changed in place\n"
    target = {"SSEKMS": {"KMSKeyArn": kms_arn}}

    s3.put_object(Bucket=bucket, Key="sse-s3.txt", Body=payload, ServerSideEncryption="AES256")
    s3.update_object_encryption(Bucket=bucket, Key="sse-s3.txt", ObjectEncryption=target)
    rekeyed = s3.head_object(Bucket=bucket, Key="sse-s3.txt")
    assert rekeyed.get("ServerSideEncryption") == "aws:kms", (
        f"the updated SSE-S3 object reports ServerSideEncryption "
        f"{rekeyed.get('ServerSideEncryption')!r}, expected 'aws:kms'"
    )
    assert rekeyed.get("SSEKMSKeyId") == kms_arn, (
        "the updated SSE-S3 object names a different KMS key than the one requested"
    )

    customer_key = hashlib.sha256(f"source key {bucket}".encode()).digest()
    ssec = {"SSECustomerAlgorithm": "AES256", "SSECustomerKey": customer_key}
    s3.put_object(Bucket=bucket, Key="sse-c.txt", Body=payload, **ssec)

    status, code, message = _refusal(
        lambda: s3.update_object_encryption(Bucket=bucket, Key="sse-c.txt", ObjectEncryption=target)
    )
    assert (code, message) == _UNSUPPORTED_SOURCE, (
        f"UpdateObjectEncryption of an SSE-C object was refused with {(code, message)!r}, "
        f"expected {_UNSUPPORTED_SOURCE!r}"
    )
    assert status == 400, f"the refused UpdateObjectEncryption answered HTTP {status!r}, expected 400"

    kept = s3.head_object(Bucket=bucket, Key="sse-c.txt", **ssec)
    assert kept.get("SSECustomerAlgorithm") == "AES256", (
        f"after the refusal the SSE-C object reports SSECustomerAlgorithm "
        f"{kept.get('SSECustomerAlgorithm')!r}, expected 'AES256'"
    )
    assert "ServerSideEncryption" not in kept, (
        f"after the refusal the SSE-C object reports ServerSideEncryption "
        f"{kept.get('ServerSideEncryption')!r}, expected none"
    )
    assert "SSEKMSKeyId" not in kept, (
        "after the refusal the SSE-C object names a KMS key, expected none"
    )
    body = s3.get_object(Bucket=bucket, Key="sse-c.txt", **ssec)["Body"].read()
    assert body == payload, f"after the refusal the SSE-C object reads {body!r}, expected {payload!r}"
    status, code, message = _refusal(lambda: s3.get_object(Bucket=bucket, Key="sse-c.txt"))
    assert (code, message) == _KEY_REQUIRED, (
        f"after the refusal GetObject of the SSE-C object without its key was refused with "
        f"{(code, message)!r}, expected {_KEY_REQUIRED!r}"
    )
    assert status == 400, (
        f"after the refusal GetObject of the SSE-C object without its key answered HTTP "
        f"{status!r}, expected 400"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
