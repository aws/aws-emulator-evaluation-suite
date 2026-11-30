"""create-multipart-upload-customer-key-with-server-side-encryption-header-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-multipart-upload-customer-key-with-server-side-encryption-header-rejected"
GROUP = "object-encryption"
SERVICES = ["s3"]

_CONFLICT = (
    "InvalidArgument",
    "Server Side Encryption with Customer provided key is incompatible with the encryption "
    "method specified",
)
_KEY_REQUIRED = (
    "InvalidRequest",
    "The object was stored using a form of Server Side Encryption. The correct parameters must "
    "be provided to retrieve the object.",
)


def _refusal(fn) -> tuple[int, str, str]:
    """(HTTP status, code, message) of the error ``fn`` raises; raises if it succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _uploads_for(s3, bucket: str, key: str) -> list[str]:
    pages = s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=key)
    return [u["UploadId"] for page in pages for u in page.get("Uploads", []) if u["Key"] == key]


def _abort(s3, bucket: str, key: str, upload_id: str) -> None:
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


def _drop_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every object, then the bucket, and wait until it is gone."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                _abort(s3, bucket, up["Key"], up["UploadId"])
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
    """CreateMultipartUpload with a customer-provided key and an x-amz-server-side-encryption
    header is refused as incompatible and opens no upload; with the key alone the upload completes
    and its object reads back only under that key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerSideEncryptionCustomerKeys.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ssec-mpu-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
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

    customer_key = hashlib.sha256(f"upload key {bucket}".encode()).digest()
    ssec = {"SSECustomerAlgorithm": "AES256", "SSECustomerKey": customer_key}
    part_bytes = b"one part of a customer-key upload\n" * 8

    ok_key = "uploads/accepted.bin"
    started = s3.create_multipart_upload(Bucket=bucket, Key=ok_key, **ssec)
    upload_id = started["UploadId"]
    ctx.on_cleanup(lambda uid=upload_id: _abort(s3, bucket, ok_key, uid))
    assert started.get("SSECustomerAlgorithm") == "AES256", (
        f"the SSE-C upload reported SSECustomerAlgorithm {started.get('SSECustomerAlgorithm')!r}"
    )
    part = s3.upload_part(
        Bucket=bucket, Key=ok_key, UploadId=upload_id, PartNumber=1, Body=part_bytes, **ssec
    )
    s3.complete_multipart_upload(
        Bucket=bucket, Key=ok_key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]},
        **ssec,
    )
    body = s3.get_object(Bucket=bucket, Key=ok_key, **ssec)["Body"].read()
    assert body == part_bytes, f"the completed SSE-C upload read back {len(body)} bytes, not {len(part_bytes)}"
    status, code, message = _refusal(lambda: s3.get_object(Bucket=bucket, Key=ok_key))
    assert (code, message) == _KEY_REQUIRED, (
        f"GetObject of the SSE-C upload without its key was refused with {(code, message)!r}, "
        f"expected {_KEY_REQUIRED!r}"
    )
    assert status == 400, f"GetObject of the SSE-C upload without its key answered HTTP {status!r}, expected 400"

    bad_key = "uploads/refused.bin"
    status, code, message = _refusal(
        lambda: s3.create_multipart_upload(
            Bucket=bucket, Key=bad_key, ServerSideEncryption="AES256", **ssec
        )
    )
    assert (code, message) == _CONFLICT, (
        f"SSE-C with an SSE header was refused with {(code, message)!r}, expected {_CONFLICT!r}"
    )
    assert status == 400, f"the conflicting CreateMultipartUpload answered HTTP {status!r}, expected 400"

    opened = _uploads_for(s3, bucket, bad_key)
    assert opened == [], f"the refused CreateMultipartUpload left {len(opened)} upload(s) open"
    _, missing, _ = _refusal(lambda: s3.head_object(Bucket=bucket, Key=bad_key))
    assert missing == "404", f"HeadObject of the refused key answered {missing!r}, expected '404'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
