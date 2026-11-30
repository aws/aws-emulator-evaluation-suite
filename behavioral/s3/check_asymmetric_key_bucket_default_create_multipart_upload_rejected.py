"""asymmetric-key-bucket-default-create-multipart-upload-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asymmetric-key-bucket-default-create-multipart-upload-rejected"
GROUP = "default-encryption"
SERVICES = ["s3"]

_REFUSED = (400, "KMS.InvalidKeyUsageException", "You cannot generate a data key with an asymmetric CMK")
_PART = b"archive segment\n" * 64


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
    """Run ``undo()``, letting through only the codes that mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error_of(fn):
    """The (status, code, message) ``fn`` fails with; returning normally is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], exc.response["Error"].get("Code"),
                exc.response["Error"].get("Message"))
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _uploads(s3, bucket: str) -> list:
    """Every (key, upload id) in progress in ``bucket``."""
    found = []
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        found.extend((u["Key"], u["UploadId"]) for u in page.get("Uploads", []))
    return found


def _remove_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete objects, then the bucket, waiting until it no longer exists."""
    for key, upload_id in _uploads(s3, bucket):
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)
    s3.get_waiter("bucket_not_exists").wait(Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 15})


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A multipart upload that inherits an asymmetric-key SSE-KMS bucket default is refused at
    initiation and leaves no upload open; one that names SSE-S3 itself starts and completes.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateMultipartUpload.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    key_arn = kms.create_key(KeySpec="RSA_3072", KeyUsage="ENCRYPT_DECRYPT", Description="sim2real mpu default",
                             Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, _teardown(lambda: _schedule_key_deletion(kms, KeyId=key_arn, PendingWindowInDays=7),
                             "NotFoundException"))

    bucket = ctx.unique_name("sim2real-asympu-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    _on_cleanup(ctx, _teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [
        {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_arn}}]})

    refused = _error_of(lambda: s3.create_multipart_upload(Bucket=bucket, Key="inherits.bin"))
    assert refused == _REFUSED, f"initiating an upload under the asymmetric default answered {refused!r}"
    open_now = _uploads(s3, bucket)
    assert open_now == [], f"the refused initiation left {len(open_now)} upload(s) open: {[k for k, _ in open_now]!r}"

    started = s3.create_multipart_upload(Bucket=bucket, Key="explicit.bin", ServerSideEncryption="AES256")
    upload_id = started["UploadId"]
    assert started.get("ServerSideEncryption") == "AES256", f"the explicit SSE-S3 initiation reported {started!r}"
    part = s3.upload_part(Bucket=bucket, Key="explicit.bin", UploadId=upload_id, PartNumber=1, Body=_PART)
    s3.complete_multipart_upload(Bucket=bucket, Key="explicit.bin", UploadId=upload_id,
                                 MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]})
    fetched = s3.get_object(Bucket=bucket, Key="explicit.bin")
    content = fetched["Body"].read()
    assert (content == _PART, fetched.get("ServerSideEncryption")) == (True, "AES256"), (
        f"the completed object holds {len(content)} bytes under {fetched.get('ServerSideEncryption')!r}"
    )
    missing = _error_of(lambda: s3.head_object(Bucket=bucket, Key="inherits.bin"))
    assert missing[:2] == (404, "404"), f"the refused key exists after all: {missing!r}"
    left = _uploads(s3, bucket)
    assert left == [], f"uploads still open after completion: {[k for k, _ in left]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
