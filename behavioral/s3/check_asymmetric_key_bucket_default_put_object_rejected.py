"""asymmetric-key-bucket-default-put-object-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asymmetric-key-bucket-default-put-object-rejected"
GROUP = "default-encryption"
SERVICES = ["s3"]

_ASYMMETRIC_REFUSAL = (400, "KMS.InvalidKeyUsageException",
                       "You cannot generate a data key with an asymmetric CMK")
_PAYLOAD = b"ledger row 0001\n"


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


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(HTTP status, code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _new_key(ctx, kms, spec: str) -> str:
    """A customer managed encryption key of ``spec``; its deletion is scheduled in cleanup."""
    meta = kms.create_key(KeySpec=spec, KeyUsage="ENCRYPT_DECRYPT", Description="sim2real bucket default",
                          Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    arn = meta["Arn"]
    _on_cleanup(ctx, _teardown(lambda a=arn: _schedule_key_deletion(kms, KeyId=a, PendingWindowInDays=7),
                             "NotFoundException"))
    return arn


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every version in ``bucket``, the bucket, and wait until it is gone."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)
    s3.get_waiter("bucket_not_exists").wait(Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 15})


def _put_once_default_settles(ctx, put):
    """``put()``, retried while the replaced asymmetric default still answers; bounded in time and tries."""
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 30.0))
    for attempt in range(10):
        try:
            return put()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _ASYMMETRIC_REFUSAL[1] or time.monotonic() > deadline:
                raise
            time.sleep(min(2.0, 0.5 * (attempt + 1)))
    return put()


def _stored_default(ctx, s3, bucket: str, key_arn: str) -> dict:
    """The bucket's default rule, read until it names ``key_arn`` or a bounded wait ends."""
    deadline = time.monotonic() + max(10.0, min(30.0, _time_left(ctx) - 30.0))
    while True:
        rule = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"][0]
        by_default = rule["ApplyServerSideEncryptionByDefault"]
        if by_default.get("KMSMasterKeyID") == key_arn or time.monotonic() > deadline:
            return by_default
        time.sleep(1)


def _kms_default(key_arn: str) -> dict:
    return {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms",
                                                              "KMSMasterKeyID": key_arn}}]}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """S3 accepts an asymmetric KMS key as a bucket's SSE-KMS default, but an upload relying on it
    is refused because S3 encrypts only with symmetric keys; pointing the default at one fixes it.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ServerSideEncryptionByDefault.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    asymmetric = _new_key(ctx, kms, "RSA_2048")
    symmetric = _new_key(ctx, kms, "SYMMETRIC_DEFAULT")

    bucket = ctx.unique_name("sim2real-asymdef-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    _on_cleanup(ctx, _teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))

    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=_kms_default(asymmetric))
    by_default = _stored_default(ctx, s3, bucket, asymmetric)
    assert (by_default["SSEAlgorithm"], by_default.get("KMSMasterKeyID")) == ("aws:kms", asymmetric), (
        f"the stored default was {by_default!r}, expected aws:kms under the asymmetric key"
    )

    got = _refusal(lambda: s3.put_object(Bucket=bucket, Key="refused.txt", Body=_PAYLOAD))
    assert got == _ASYMMETRIC_REFUSAL, f"an upload under the asymmetric default answered {got!r}"
    missing = _refusal(lambda: s3.head_object(Bucket=bucket, Key="refused.txt"))
    assert missing[:2] == (404, "404"), f"the refused upload left an object behind: {missing!r}"

    # An explicit SSE-S3 request does not consult the KMS default, so it is the legal neighbour.
    explicit = s3.put_object(Bucket=bucket, Key="explicit.txt", Body=_PAYLOAD, ServerSideEncryption="AES256")
    assert explicit.get("ServerSideEncryption") == "AES256", f"the explicit SSE-S3 upload reported {explicit!r}"
    head = s3.head_object(Bucket=bucket, Key="explicit.txt")
    assert (head["ContentLength"], head.get("ServerSideEncryption")) == (len(_PAYLOAD), "AES256"), (
        f"the explicit SSE-S3 object reads back as {head!r}"
    )

    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=_kms_default(symmetric))
    made = _put_once_default_settles(ctx, lambda: s3.put_object(Bucket=bucket, Key="refused.txt", Body=_PAYLOAD))
    assert (made.get("ServerSideEncryption"), made.get("SSEKMSKeyId")) == ("aws:kms", symmetric), (
        f"the upload under the symmetric default reported {made.get('ServerSideEncryption')!r} "
        f"with a key that matched: {made.get('SSEKMSKeyId') == symmetric}"
    )
    fetched = s3.get_object(Bucket=bucket, Key="refused.txt")
    body = fetched["Body"].read()
    assert body == _PAYLOAD, f"the object written under the symmetric default reads back as {body!r}"
    assert (fetched.get("ServerSideEncryption"), fetched.get("SSEKMSKeyId") == symmetric) == ("aws:kms", True), (
        f"the object written under the symmetric default reads back as {fetched.get('ServerSideEncryption')!r} "
        f"with a key that matched: {fetched.get('SSEKMSKeyId') == symmetric}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
