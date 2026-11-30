"""update-object-encryption-on-a-dsse-kms-object-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-object-encryption-on-a-dsse-kms-object-rejected"
GROUP = "object-encryption"
SERVICES = ["s3"]

_DSSE_MESSAGE = "Source objects with encryption type 'DSSE' are not supported."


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


def _make_key(ctx, kms, role: str) -> str:
    """Create a customer-managed key; its deletion is scheduled once the objects using it are gone."""
    arn = kms.create_key(
        Description=f"sim2real {role} key for dual-layer re-encryption refusal",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, lambda: _schedule_key_deletion(kms, KeyId=arn, PendingWindowInDays=7))
    return arn


def _empty_then_delete(s3, bucket: str) -> None:
    """Delete each object version and marker, then the bucket; only NoSuchBucket counts as gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            entries = page.get("Versions", []) + page.get("DeleteMarkers", [])
            for entry in entries:
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
        # The key is scheduled for deletion next, so wait until the bucket is really gone.
        s3.get_waiter("bucket_not_exists").wait(
            Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _code_and_message(call) -> tuple:
    """The (code, message) ``call`` fails with; raises AssertionError if it succeeds instead."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"UpdateObjectEncryption was accepted where AWS refuses it: {outcome!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UpdateObjectEncryption refuses an object under dual-layer SSE (DSSE-KMS) and leaves it on its
    original key, while a single-layer SSE-KMS object on that same key is re-keyed by the same call.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/update-sse-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    first_key = _make_key(ctx, kms, "original")
    second_key = _make_key(ctx, kms, "replacement")

    bucket = ctx.unique_name("sim2real-uoe-dsse-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    _on_cleanup(ctx, lambda: _empty_then_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    rekey = {"SSEKMS": {"KMSKeyArn": second_key}}

    # Positive control: single-layer SSE-KMS under the same original key is re-keyed.
    s3.put_object(Bucket=bucket, Key="single-layer.txt", Body=b"one layer",
                  ServerSideEncryption="aws:kms", SSEKMSKeyId=first_key)
    s3.update_object_encryption(Bucket=bucket, Key="single-layer.txt", ObjectEncryption=rekey)
    control = s3.head_object(Bucket=bucket, Key="single-layer.txt")
    assert control.get("ServerSideEncryption") == "aws:kms", (
        f"the SSE-KMS control reports {control.get('ServerSideEncryption')!r} after re-keying"
    )
    assert control.get("SSEKMSKeyId") == second_key, (
        "the SSE-KMS control is not on the replacement key after re-keying "
        f"(on the original key: {control.get('SSEKMSKeyId') == first_key})"
    )

    body = b"two layers of encryption"
    s3.put_object(Bucket=bucket, Key="dual-layer.txt", Body=body,
                  ServerSideEncryption="aws:kms:dsse", SSEKMSKeyId=first_key)
    before = s3.head_object(Bucket=bucket, Key="dual-layer.txt")
    assert before.get("ServerSideEncryption") == "aws:kms:dsse", (
        f"the dual-layer object was stored as {before.get('ServerSideEncryption')!r}"
    )

    got = _code_and_message(lambda: s3.update_object_encryption(
        Bucket=bucket, Key="dual-layer.txt", ObjectEncryption=rekey))
    assert got == ("InvalidRequest", _DSSE_MESSAGE), (
        f"a DSSE-KMS object is not re-encryptable: expected ('InvalidRequest', {_DSSE_MESSAGE!r}), "
        f"got {got!r}"
    )

    # Effect absent: still dual-layer, still on the original key, same ETag and bytes.
    after = s3.head_object(Bucket=bucket, Key="dual-layer.txt")
    assert after.get("ServerSideEncryption") == "aws:kms:dsse", (
        f"the refused object changed encryption type to {after.get('ServerSideEncryption')!r}"
    )
    assert after.get("SSEKMSKeyId") == first_key, (
        "the refused object moved off its original key "
        f"(now on the replacement key: {after.get('SSEKMSKeyId') == second_key})"
    )
    assert after["ETag"] == before["ETag"], f"ETag changed {before['ETag']!r} -> {after['ETag']!r}"
    read = s3.get_object(Bucket=bucket, Key="dual-layer.txt")["Body"].read()
    assert read == body, f"the dual-layer object reads back {read!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
