"""sse-c-checksum-multipart-complete-without-customer-key-rejected."""
from __future__ import annotations

import base64
import hashlib
import os

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sse-c-checksum-multipart-complete-without-customer-key-rejected"
GROUP = "encryption"
SERVICES = ["s3"]

_MIB = 1024 * 1024


def _not_found_ok(undo, *codes: str):
    """Cleanup wrapper: ``undo()`` may answer only the listed not-found codes, else it raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return call


def _answer(fn):
    """The refusal ``fn`` draws as (code, status, message); it raises if ``fn`` succeeds."""
    try:
        out = fn()
    except ClientError as exc:
        meta = exc.response.get("ResponseMetadata", {})
        err = exc.response.get("Error", {})
        return err.get("Code"), meta.get("HTTPStatusCode"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _empty_bucket(s3, bucket: str) -> None:
    """Abort every open upload and delete every object in ``bucket``."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for item in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=item["Key"], UploadId=item["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An SSE-C multipart upload created with a checksum algorithm cannot be completed without
    the customer key headers; nothing is assembled, and the same call with the key completes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html
    """
    s3 = ctx.client("s3", config=Config(request_checksum_calculation="when_required",
                                        response_checksum_validation="when_required"))
    bucket = ctx.unique_name("sim2real-ssecsum-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_not_found_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(_not_found_ok(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    # SSE-C writes are blocked on a new bucket until its encryption rule allows them.
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={"Rules": [{
            "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
            "BlockedEncryptionTypes": {"EncryptionType": ["NONE"]},
        }]},
    )

    secret = os.urandom(32)
    secret_md5 = base64.b64encode(hashlib.md5(secret).digest()).decode()
    sse = {"SSECustomerAlgorithm": "AES256", "SSECustomerKey": secret}
    obj = "checksummed/object.bin"
    first = os.urandom(5 * _MIB)
    second = os.urandom(_MIB)

    mpu = s3.create_multipart_upload(Bucket=bucket, Key=obj, ChecksumAlgorithm="SHA256", **sse)
    upload_id = mpu["UploadId"]
    ctx.on_cleanup(_not_found_ok(
        lambda uid=upload_id: s3.abort_multipart_upload(Bucket=bucket, Key=obj, UploadId=uid),
        "NoSuchUpload", "NoSuchBucket"))
    assert mpu.get("ChecksumAlgorithm") == "SHA256", (
        f"CreateMultipartUpload echoed ChecksumAlgorithm {mpu.get('ChecksumAlgorithm')!r}"
    )

    parts = []
    for number, body in ((1, first), (2, second)):
        digest = _sha256_b64(body)
        res = s3.upload_part(Bucket=bucket, Key=obj, UploadId=upload_id, PartNumber=number,
                             Body=body, ChecksumSHA256=digest, **sse)
        assert res.get("ChecksumSHA256") == digest, (
            f"UploadPart {number} stored checksum {res.get('ChecksumSHA256')!r}, sent {digest!r}"
        )
        parts.append({"PartNumber": number, "ETag": res["ETag"], "ChecksumSHA256": digest})

    keyless = _answer(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=obj, UploadId=upload_id, MultipartUpload={"Parts": parts}))
    assert keyless == ("InvalidRequest", 400, (
        "The object was stored using a form of Server Side Encryption. Correct SSE-C request "
        "parameters are required for this request when specifying checksums for each part."
    )), (
        f"CompleteMultipartUpload without the key answered {keyless!r}"
    )

    still_open = [u["UploadId"] for u in
                  s3.list_multipart_uploads(Bucket=bucket, Prefix=obj).get("Uploads", [])]
    assert still_open == [upload_id], (
        f"after the refused completion the open uploads for the key were {len(still_open)} "
        f"(expected exactly the one created)"
    )
    absent = _answer(lambda: s3.head_object(Bucket=bucket, Key=obj, **sse))
    assert absent == ("404", 404, "Not Found"), f"HeadObject after the refusal answered {absent!r}"

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=obj, UploadId=upload_id, MultipartUpload={"Parts": parts}, **sse)
    assert done["ETag"].strip('"').endswith("-2"), (
        f"CompleteMultipartUpload with the key gave ETag {done['ETag']!r}, not a two-part ETag"
    )
    got = s3.get_object(Bucket=bucket, Key=obj, **sse)
    data = got["Body"].read()
    assert data == first + second, (
        f"GetObject returned {len(data)} bytes, not the {len(first) + len(second)} uploaded in order"
    )
    assert got.get("SSECustomerKeyMD5") == secret_md5, (
        f"GetObject echoed key MD5 {got.get('SSECustomerKeyMD5')!r}, expected {secret_md5!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
