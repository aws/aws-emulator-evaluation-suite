"""multipart-upload-under-rsa-kms-key-rejected-at-create."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multipart-upload-under-rsa-kms-key-rejected-at-create"
GROUP = "encryption"
SERVICES = ["s3"]

_PART = b"one-part upload body\n" * 8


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


def _cmk(kms, ctx, spec: str) -> str:
    """A KMS key of ``spec`` for encryption, scheduled for deletion in cleanup."""
    meta = kms.create_key(
        KeySpec=spec,
        KeyUsage="ENCRYPT_DECRYPT",
        Description=ctx.unique_name("sim2real-mpu-keyspec-"),
        Tags=[{"TagKey": "sim2real", "TagValue": "mpu-keyspec"}],
    )["KeyMetadata"]
    _on_cleanup(ctx, _teardown(
        lambda k=meta["KeyId"]: _schedule_key_deletion_checked(kms, KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))
    return meta["Arn"]


def _uploads_for(s3, bucket: str, key: str) -> list[str]:
    ids = []
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=key):
        ids.extend(u["UploadId"] for u in page.get("Uploads", []) if u["Key"] == key)
    return ids


def _clear_bucket(s3, bucket: str) -> None:
    """Abort open uploads and delete objects, then the bucket."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for u in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=u["Key"], UploadId=u["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A multipart upload naming an RSA key for SSE-KMS is refused when it is created and opens no
    upload; the same upload under a symmetric key completes and reads back under that key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    rsa_arn = _cmk(kms, ctx, "RSA_2048")
    sym_arn = _cmk(kms, ctx, "SYMMETRIC_DEFAULT")

    bucket = ctx.unique_name("sim2real-mpu-keyspec-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    _on_cleanup(ctx, _teardown(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))

    key = "parts/assembled.bin"
    code, message = _refusal(lambda: s3.create_multipart_upload(
        Bucket=bucket, Key=key, ServerSideEncryption="aws:kms", SSEKMSKeyId=rsa_arn,
    ))
    assert (code, message) == (
        "KMS.InvalidKeyUsageException", "You cannot generate a data key with an asymmetric CMK",
    ), f"CreateMultipartUpload under an RSA_2048 key was answered {(code, message)!r}"
    stray = _uploads_for(s3, bucket, key)
    assert stray == [], f"the refused CreateMultipartUpload left {len(stray)} open upload(s)"

    upload_id = s3.create_multipart_upload(
        Bucket=bucket, Key=key, ServerSideEncryption="aws:kms", SSEKMSKeyId=sym_arn,
    )["UploadId"]
    _on_cleanup(ctx, _teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload",
    ))
    part = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=_PART)
    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]},
    )

    obj = s3.get_object(Bucket=bucket, Key=key)
    data = obj["Body"].read()
    assert data == _PART, f"the completed object holds {len(data)} bytes, expected {len(_PART)}"
    assert obj.get("SSEKMSKeyId") == sym_arn, (
        "the completed object is not encrypted under the symmetric key its upload named"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
