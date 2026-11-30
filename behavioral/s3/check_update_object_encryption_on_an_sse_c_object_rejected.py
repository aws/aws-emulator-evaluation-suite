"""update-object-encryption-on-an-sse-c-object-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-object-encryption-on-an-sse-c-object-rejected"
GROUP = "object-encryption"
SERVICES = ["s3"]

_SSEC_MESSAGE = "Source objects with encryption type 'SSE-C' are not supported."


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


def _own_key(ctx, kms) -> str:
    """A customer-managed key for the re-encryption; its deletion is scheduled after the bucket."""
    arn = kms.create_key(
        Description="sim2real target key for in-place object re-encryption",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, lambda: _schedule_key_deletion(kms, KeyId=arn, PendingWindowInDays=7))
    return arn


def _purge(s3, bucket: str) -> None:
    """Remove every version and delete marker, then the bucket; anything but NoSuchBucket raises."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
        # The key is scheduled for deletion next, so wait until the bucket is really gone.
        s3.get_waiter("bucket_not_exists").wait(
            Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(call) -> tuple:
    """(code, message) of the error ``call`` raises; an accepted request fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was accepted, but AWS refuses it: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UpdateObjectEncryption refuses an object stored under a customer-provided key (SSE-C) and
    leaves it readable with that key, while an SSE-S3 object beside it moves to SSE-KMS.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/update-sse-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    target_key = _own_key(ctx, kms)

    bucket = ctx.unique_name("sim2real-uoe-ssec-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    _on_cleanup(ctx, lambda: _purge(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    # New buckets block SSE-C uploads by default; this bucket opts back in so the object can exist.
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={"Rules": [{
            "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
            "BlockedEncryptionTypes": {"EncryptionType": ["NONE"]},
        }]},
    )

    # Positive control: an SSE-S3 object in the same bucket takes the identical request.
    s3.put_object(Bucket=bucket, Key="managed.txt", Body=b"server-managed bytes")
    s3.update_object_encryption(
        Bucket=bucket, Key="managed.txt",
        ObjectEncryption={"SSEKMS": {"KMSKeyArn": target_key}},
    )
    moved = s3.head_object(Bucket=bucket, Key="managed.txt")
    assert (moved.get("ServerSideEncryption"), moved.get("SSEKMSKeyId")) == ("aws:kms", target_key), (
        f"the SSE-S3 control did not move to the target key: "
        f"{moved.get('ServerSideEncryption')!r} under a key matching={moved.get('SSEKMSKeyId') == target_key}"
    )

    customer_key = hashlib.sha256(bucket.encode()).digest()
    sse_c = {"SSECustomerAlgorithm": "AES256", "SSECustomerKey": customer_key}
    body = b"bytes only the customer key opens"
    s3.put_object(Bucket=bucket, Key="customer-keyed.txt", Body=body, **sse_c)

    got = _refusal(lambda: s3.update_object_encryption(
        Bucket=bucket, Key="customer-keyed.txt",
        ObjectEncryption={"SSEKMS": {"KMSKeyArn": target_key}},
    ))
    assert got == ("InvalidRequest", _SSEC_MESSAGE), (
        f"an SSE-C object is not re-encryptable: expected ('InvalidRequest', {_SSEC_MESSAGE!r}), "
        f"got {got!r}"
    )

    # Effect absent: the object is still under the customer key and opens only with it.
    head = s3.head_object(Bucket=bucket, Key="customer-keyed.txt", **sse_c)
    assert head.get("SSECustomerAlgorithm") == "AES256", (
        f"the refused object no longer reports SSE-C: {head.get('SSECustomerAlgorithm')!r}"
    )
    stray = sorted(k for k in ("ServerSideEncryption", "SSEKMSKeyId") if k in head)
    assert stray == [], f"the refused object gained KMS encryption fields {stray!r}"
    read = s3.get_object(Bucket=bucket, Key="customer-keyed.txt", **sse_c)["Body"].read()
    assert read == body, f"the SSE-C object reads back {read!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
