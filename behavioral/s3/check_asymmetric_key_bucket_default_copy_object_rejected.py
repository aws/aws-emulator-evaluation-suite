"""asymmetric-key-bucket-default-copy-object-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asymmetric-key-bucket-default-copy-object-rejected"
GROUP = "default-encryption"
SERVICES = ["s3"]

_EXPECTED = ("KMS.InvalidKeyUsageException", "You cannot generate a data key with an asymmetric CMK")
_SOURCE = b'{"order": 41, "status": "packed"}\n'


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
    """``undo()`` as a cleanup; any error but the named not-found codes propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _code_and_message(fn):
    """The error code and message ``fn`` raises; a call that goes through raises AssertionError."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted although a refusal was expected: {outcome!r}")


def _clear(s3, bucket: str) -> None:
    """Empty and delete ``bucket``, then wait for it to be gone."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)
    s3.get_waiter("bucket_not_exists").wait(Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 15})


def _keys(s3, bucket: str) -> set:
    return {o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in page.get("Contents", [])}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A copy that falls back to an asymmetric-key SSE-KMS bucket default is refused and writes no
    destination, while the source stays readable and a copy naming SSE-S3 lands the same bytes.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    rsa_key = kms.create_key(KeySpec="RSA_4096", KeyUsage="ENCRYPT_DECRYPT", Description="sim2real copy default",
                             Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, _teardown(lambda: _schedule_key_deletion(kms, KeyId=rsa_key, PendingWindowInDays=7),
                             "NotFoundException"))

    bucket = ctx.unique_name("sim2real-asymcp-")
    request = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        request["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**request)
    _on_cleanup(ctx, _teardown(lambda: _clear(s3, bucket), "NoSuchBucket"))

    # The source is written before the default changes, under the bucket's SSE-S3 base encryption.
    s3.put_object(Bucket=bucket, Key="orders/source.json", Body=_SOURCE)
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [
        {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": rsa_key}}]})
    source = {"Bucket": bucket, "Key": "orders/source.json"}

    got = _code_and_message(lambda: s3.copy_object(Bucket=bucket, Key="orders/inherited.json", CopySource=source))
    assert got == _EXPECTED, f"a copy inheriting the asymmetric default answered {got!r}"
    after_refusal = _keys(s3, bucket)
    assert after_refusal == {"orders/source.json"}, f"after the refused copy the bucket holds {sorted(after_refusal)!r}"

    original = s3.get_object(Bucket=bucket, Key="orders/source.json")
    assert (original["Body"].read(), original.get("ServerSideEncryption")) == (_SOURCE, "AES256"), (
        "the source changed after the refused copy"
    )

    copied = s3.copy_object(Bucket=bucket, Key="orders/explicit.json", CopySource=source,
                            ServerSideEncryption="AES256")
    assert copied.get("ServerSideEncryption") == "AES256", f"the SSE-S3 copy reported {copied!r}"
    landed = s3.get_object(Bucket=bucket, Key="orders/explicit.json")
    data = landed["Body"].read()
    assert (data, landed.get("ServerSideEncryption")) == (_SOURCE, "AES256"), (
        f"the SSE-S3 copy reads back {data!r} under {landed.get('ServerSideEncryption')!r}"
    )
    final = _keys(s3, bucket)
    assert final == {"orders/source.json", "orders/explicit.json"}, f"the bucket ends with {sorted(final)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
