"""dsse-kms-bucket-default-under-an-asymmetric-key-put-object-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dsse-kms-bucket-default-under-an-asymmetric-key-put-object-rejected"
GROUP = "default-encryption"
SERVICES = ["s3"]

_KEY_USAGE_REFUSAL = (400, "KMS.InvalidKeyUsageException",
                      "You cannot generate a data key with an asymmetric CMK")
_BODY = b"dual layer sample\n"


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
    """Cleanup wrapper: ``undo()`` may only fail with one of ``not_found``; anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _failure(fn):
    """Status, code and message of the refusal ``fn`` meets; it must not succeed."""
    try:
        value = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], error.get("Code"), error.get("Message")
    raise AssertionError(f"the request should have been refused; it returned {value!r}")


def _dsse(key_arn: str) -> dict:
    return {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms:dsse",
                                                              "KMSMasterKeyID": key_arn}}]}


def _encryption_key(ctx, kms, spec: str) -> str:
    """Create an ENCRYPT_DECRYPT key of ``spec`` whose deletion cleanup schedules."""
    arn = kms.create_key(KeySpec=spec, KeyUsage="ENCRYPT_DECRYPT", Description="sim2real dsse default",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, _teardown(lambda: _schedule_key_deletion(kms, KeyId=arn, PendingWindowInDays=7),
                             "NotFoundException"))
    return arn


def _tear_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)
    s3.get_waiter("bucket_not_exists").wait(Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 15})


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A DSSE-KMS bucket default naming an asymmetric key is stored as given, yet an upload under it
    is refused and writes nothing; under a symmetric key the same upload is stored as aws:kms:dsse.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/specifying-dsse-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    asymmetric = _encryption_key(ctx, kms, "RSA_2048")
    symmetric = _encryption_key(ctx, kms, "SYMMETRIC_DEFAULT")

    bucket = ctx.unique_name("sim2real-dssedef-")
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    _on_cleanup(ctx, _teardown(lambda: _tear_bucket(s3, bucket), "NoSuchBucket"))

    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=_dsse(asymmetric))
    read_until = time.monotonic() + max(10.0, min(30.0, ctx.time_left() - 30.0))
    while True:
        rule = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"][0]
        applied = rule["ApplyServerSideEncryptionByDefault"]
        if applied.get("KMSMasterKeyID") == asymmetric or time.monotonic() > read_until:
            break
        time.sleep(1)
    assert (applied["SSEAlgorithm"], applied.get("KMSMasterKeyID") == asymmetric) == ("aws:kms:dsse", True), (
        f"the stored default is {applied['SSEAlgorithm']!r}, key matches: {applied.get('KMSMasterKeyID') == asymmetric}"
    )

    refused = _failure(lambda: s3.put_object(Bucket=bucket, Key="layered.txt", Body=_BODY))
    assert refused == _KEY_USAGE_REFUSAL, f"an upload under the asymmetric DSSE default answered {refused!r}"
    absent = _failure(lambda: s3.head_object(Bucket=bucket, Key="layered.txt"))
    assert absent[:2] == (404, "404"), f"the refused upload is readable after all: {absent!r}"

    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=_dsse(symmetric))
    deadline = time.monotonic() + max(10.0, min(60.0, ctx.time_left() - 30.0))
    stored = None
    for attempt in range(10):
        try:
            stored = s3.put_object(Bucket=bucket, Key="layered.txt", Body=_BODY)
            break
        except ClientError as exc:
            # Only the replaced default's own refusal is waited out, for a bounded time.
            if exc.response["Error"]["Code"] != _KEY_USAGE_REFUSAL[1] or time.monotonic() > deadline:
                raise
            time.sleep(min(2.0, 0.5 * (attempt + 1)))
    assert stored is not None, "the upload was still refused after the default moved to a symmetric key"
    head = s3.head_object(Bucket=bucket, Key="layered.txt")
    assert (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId") == symmetric) == ("aws:kms:dsse", True), (
        f"the object is stored under {head.get('ServerSideEncryption')!r}, "
        f"key matches: {head.get('SSEKMSKeyId') == symmetric}"
    )
    assert s3.get_object(Bucket=bucket, Key="layered.txt")["Body"].read() == _BODY, "the object bytes changed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
