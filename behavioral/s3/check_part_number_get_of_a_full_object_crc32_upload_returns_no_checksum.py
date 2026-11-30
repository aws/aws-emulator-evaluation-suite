"""part-number-get-of-a-full-object-crc32-upload-returns-no-checksum."""

from __future__ import annotations

import base64
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "part-number-get-of-a-full-object-crc32-upload-returns-no-checksum"
GROUP = "checksums"
SERVICES = ["s3"]

_MIB = 1024 * 1024
_PART_ONE = b"F1-" + b"y" * (5 * _MIB - 3)
_PART_TWO = b"tail-part-of-a-full-object-upload:" + bytes(range(200))


def _b64_crc32(data: bytes) -> str:
    return base64.b64encode(zlib.crc32(data).to_bytes(4, "big")).decode()


def _drop_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every object, then the bucket; a missing bucket is gone."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FULL_OBJECT CRC32 multipart upload reports the CRC32 of the whole byte stream on a full
    GET, while a GET by PartNumber serves only that part's bytes and reports no checksum.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-fock-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    key = "assembled/full-object.bin"

    upload_id = s3.create_multipart_upload(
        Bucket=bucket, Key=key, ChecksumAlgorithm="CRC32", ChecksumType="FULL_OBJECT"
    )["UploadId"]
    parts = []
    for number, body in ((1, _PART_ONE), (2, _PART_TWO)):
        up = s3.upload_part(
            Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number, Body=body,
            ChecksumAlgorithm="CRC32",
        )
        parts.append({"PartNumber": number, "ETag": up["ETag"], "ChecksumCRC32": up["ChecksumCRC32"]})
    whole_crc = _b64_crc32(_PART_ONE + _PART_TWO)
    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload={"Parts": parts},
        ChecksumCRC32=whole_crc, ChecksumType="FULL_OBJECT",
    )
    assert done.get("ChecksumCRC32") == whole_crc, (
        f"CompleteMultipartUpload stored CRC32 {done.get('ChecksumCRC32')!r}, expected the "
        f"whole-stream {whole_crc!r}"
    )

    whole = s3.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    whole_body = whole["Body"].read()
    assert whole_body == _PART_ONE + _PART_TWO, f"full GET returned {len(whole_body)} bytes"
    assert (whole.get("ChecksumCRC32"), whole.get("ChecksumType")) == (whole_crc, "FULL_OBJECT"), (
        f"full GET reported CRC32 {whole.get('ChecksumCRC32')!r} type "
        f"{whole.get('ChecksumType')!r}, expected {whole_crc!r} FULL_OBJECT"
    )

    got = s3.get_object(Bucket=bucket, Key=key, PartNumber=2, ChecksumMode="ENABLED")
    body = got["Body"].read()
    assert body == _PART_TWO, f"GET PartNumber=2 returned {len(body)} bytes, not part two"
    assert got.get("PartsCount") == 2, f"GET PartNumber=2 PartsCount was {got.get('PartsCount')!r}"
    sums = {k: got[k] for k in got if k.startswith("Checksum")}
    assert sums == {}, f"GET PartNumber=2 returned checksum fields {sums!r}; expected none"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
