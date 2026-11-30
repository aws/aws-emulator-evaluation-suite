"""sse-c-multipart-upload-completes-without-customer-key-headers."""
from __future__ import annotations

import base64
import hashlib
import os

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sse-c-multipart-upload-completes-without-customer-key-headers"
GROUP = "encryption"
SERVICES = ["s3"]

_MIB = 1024 * 1024


def _gone(undo, *codes: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, HTTP status, message) of the ClientError ``fn`` raises; success is a failure."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return err.get("Code"), status, err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drain(s3, bucket: str) -> None:
    """Abort open uploads and delete every object left in ``bucket``."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An SSE-C multipart upload made without a checksum algorithm completes with no SSE-C
    headers on CompleteMultipartUpload, and the assembled object is readable only with the key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/blocking-unblocking-s3-c-encryption-gpb.html
    """
    # No flexible checksums, so the upload is not one "created using a checksum algorithm".
    s3 = ctx.client("s3", config=Config(request_checksum_calculation="when_required",
                                        response_checksum_validation="when_required"))
    bucket = ctx.unique_name("sim2real-ssecmpu-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(_gone(lambda: _drain(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    # New buckets refuse SSE-C writes until the bucket's encryption rule unblocks it.
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={"Rules": [{
            "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
            "BlockedEncryptionTypes": {"EncryptionType": ["NONE"]},
        }]},
    )

    key_bytes = os.urandom(32)
    key_md5 = base64.b64encode(hashlib.md5(key_bytes).digest()).decode()
    sse = {"SSECustomerAlgorithm": "AES256", "SSECustomerKey": key_bytes}
    obj = "assembled/object.bin"
    part1 = os.urandom(5 * _MIB)
    part2 = os.urandom(_MIB // 2)

    up = s3.create_multipart_upload(Bucket=bucket, Key=obj, **sse)
    upload_id = up["UploadId"]
    ctx.on_cleanup(_gone(
        lambda uid=upload_id: s3.abort_multipart_upload(Bucket=bucket, Key=obj, UploadId=uid),
        "NoSuchUpload", "NoSuchBucket"))
    assert up.get("SSECustomerKeyMD5") == key_md5, (
        f"CreateMultipartUpload echoed key MD5 {up.get('SSECustomerKeyMD5')!r}, expected {key_md5!r}"
    )
    etags = []
    for number, body in ((1, part1), (2, part2)):
        res = s3.upload_part(Bucket=bucket, Key=obj, UploadId=upload_id, PartNumber=number,
                             Body=body, **sse)
        etags.append({"PartNumber": number, "ETag": res["ETag"]})

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=obj, UploadId=upload_id, MultipartUpload={"Parts": etags},
    )
    assert done["ETag"].strip('"').endswith("-2"), (
        f"CompleteMultipartUpload ETag {done['ETag']!r} lacks the two-part suffix"
    )

    remaining = s3.list_multipart_uploads(Bucket=bucket, Prefix=obj).get("Uploads", [])
    assert remaining == [], f"the completed upload is still listed as open: {remaining!r}"

    head = s3.head_object(Bucket=bucket, Key=obj, **sse)
    stored = (head.get("SSECustomerAlgorithm"), head.get("SSECustomerKeyMD5"),
              head.get("ContentLength"))
    assert stored == ("AES256", key_md5, len(part1) + len(part2)), (
        f"HeadObject with the key reported (algorithm, key MD5, length) {stored!r}, expected "
        f"('AES256', {key_md5!r}, {len(part1) + len(part2)})"
    )

    got = s3.get_object(Bucket=bucket, Key=obj, **sse)
    data = got["Body"].read()
    assert data == part1 + part2, (
        f"GetObject with the key returned {len(data)} bytes that are not the two parts in order "
        f"({len(part1) + len(part2)} bytes)"
    )
    assert got.get("SSECustomerKeyMD5") == key_md5, (
        f"GetObject echoed key MD5 {got.get('SSECustomerKeyMD5')!r}, expected {key_md5!r}"
    )

    keyless = _refusal(lambda: s3.get_object(Bucket=bucket, Key=obj))
    assert keyless == ("InvalidRequest", 400, (
        "The object was stored using a form of Server Side Encryption. "
        "The correct parameters must be provided to retrieve the object."
    )), f"GetObject without the key answered {keyless!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
