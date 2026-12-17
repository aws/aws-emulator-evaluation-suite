"""put-object-sse-kms-under-rsa-key-rejected-symmetric-key-accepted."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-sse-kms-under-rsa-key-rejected-symmetric-key-accepted"
GROUP = "encryption"
SERVICES = ["s3"]

_BODY = b"ciphertext lives under a symmetric key only\n"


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
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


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


def _new_key(kms, ctx, spec: str) -> str:
    """Create an encrypt/decrypt key of ``spec``; its 7-day deletion is registered at once."""
    meta = kms.create_key(
        KeySpec=spec,
        KeyUsage="ENCRYPT_DECRYPT",
        Description=ctx.unique_name("sim2real-ssekms-spec-"),
        Tags=[{"TagKey": "sim2real", "TagValue": "ssekms-spec"}],
    )["KeyMetadata"]
    _on_cleanup(ctx, _teardown(
        lambda k=meta["KeyId"]: _schedule_key_deletion_checked(kms, KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))
    return meta["Arn"]


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every version in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SSE-KMS works only under a symmetric encryption key: a PutObject naming an RSA key is
    refused and stores nothing, while the same write under a symmetric key round-trips its bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    s3 = ctx.client("s3")

    rsa_arn = _new_key(kms, ctx, "RSA_2048")
    sym_arn = _new_key(kms, ctx, "SYMMETRIC_DEFAULT")

    bucket = ctx.unique_name("sim2real-ssekms-spec-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    _on_cleanup(ctx, _teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))

    key = "records/under-rsa.txt"
    got = _refusal(lambda: s3.put_object(
        Bucket=bucket, Key=key, Body=_BODY, ServerSideEncryption="aws:kms", SSEKMSKeyId=rsa_arn,
    ))
    expected = ("KMS.InvalidKeyUsageException", "You cannot generate a data key with an asymmetric CMK")
    assert got == expected, f"PutObject under an RSA_2048 key: expected {expected!r}, got {got!r}"

    head = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert head[0] == "404", f"the refused PutObject left an object behind: HeadObject gave {head!r}"

    put = s3.put_object(
        Bucket=bucket, Key=key, Body=_BODY, ServerSideEncryption="aws:kms", SSEKMSKeyId=sym_arn,
    )
    assert put.get("ServerSideEncryption") == "aws:kms", (
        f"PutObject under the symmetric key reported encryption {put.get('ServerSideEncryption')!r}"
    )

    obj = s3.get_object(Bucket=bucket, Key=key)
    body = obj["Body"].read()
    assert body == _BODY, f"GetObject returned {body!r}, expected the {len(_BODY)} bytes written"
    assert obj.get("ServerSideEncryption") == "aws:kms", (
        f"the stored object reports encryption {obj.get('ServerSideEncryption')!r}, expected 'aws:kms'"
    )
    assert obj.get("SSEKMSKeyId") == sym_arn, (
        "the stored object names a KMS key other than the symmetric key it was written under: "
        f"{'absent' if obj.get('SSEKMSKeyId') is None else 'a different key ARN'}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
