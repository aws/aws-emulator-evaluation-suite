"""upload-part-copy-into-a-crc64nvme-full-object-upload-completes-to-the-copied-bytes-checksum."""
from __future__ import annotations

import base64
import hashlib
import re

from awscrt.checksums import crc64nvme
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-into-a-crc64nvme-full-object-upload-completes-to-the-copied-bytes-checksum"
GROUP = "multipart_checksums"
SERVICES = ["s3"]

_MIB = 1024 * 1024
_HEAD_LEN = 5 * _MIB
_TAIL_LEN = 211_337


def _filler(label: str, size: int) -> bytes:
    """``size`` reproducible bytes that differ in every 32-byte block."""
    blocks = (hashlib.sha256(f"{label}/{i}".encode()).digest() for i in range(size // 32 + 1))
    return b"".join(blocks)[:size]


def _crc64(data: bytes) -> str:
    """The base64 big-endian CRC-64/NVME S3 reports in ChecksumCRC64NVME."""
    return base64.b64encode(crc64nvme(data).to_bytes(8, "big")).decode("ascii")


def _remove_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every object, then the bucket; only NoSuchBucket means gone."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for upload in page.get("Uploads", []):
                s3.abort_multipart_upload(
                    Bucket=bucket, Key=upload["Key"], UploadId=upload["UploadId"]
                )
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _abort(s3, bucket: str, key: str, upload_id: str) -> None:
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A part copied into a CRC64NVME full-object upload carries the CRC-64/NVME of the copied range,
    and the completed object reports the CRC-64/NVME of all the copied bytes, which it serves intact.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-upcnvme-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _remove_bucket(s3, b))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK[:200]}]}
    )

    source = _filler("source-ledger", _HEAD_LEN + _TAIL_LEN)
    s3.put_object(Bucket=bucket, Key="incoming/source.bin", Body=source)
    target = "assembled/target.bin"

    opened = s3.create_multipart_upload(
        Bucket=bucket, Key=target, ChecksumAlgorithm="CRC64NVME", ChecksumType="FULL_OBJECT"
    )
    upload_id = opened["UploadId"]
    ctx.on_cleanup(lambda u=upload_id: _abort(s3, bucket, target, u))
    assert isinstance(upload_id, str) and re.fullmatch(r"[!-~]+", upload_id), (
        f"CreateMultipartUpload answered an UploadId of type {type(upload_id).__name__} "
        f"and length {len(upload_id) if isinstance(upload_id, str) else 0}, expected a non-empty opaque token"
    )
    declared = (opened.get("ChecksumAlgorithm"), opened.get("ChecksumType"))
    assert declared == ("CRC64NVME", "FULL_OBJECT"), (
        f"CreateMultipartUpload answered algorithm/type {declared!r}"
    )

    ranges = {1: (0, _HEAD_LEN - 1), 2: (_HEAD_LEN, len(source) - 1)}
    completed = []
    for number, (first, last) in ranges.items():
        result = s3.upload_part_copy(
            Bucket=bucket, Key=target, UploadId=upload_id, PartNumber=number,
            CopySource={"Bucket": bucket, "Key": "incoming/source.bin"},
            CopySourceRange=f"bytes={first}-{last}",
        )["CopyPartResult"]
        want = _crc64(source[first:last + 1])
        assert result.get("ChecksumCRC64NVME") == want, (
            f"copied part {number} reported ChecksumCRC64NVME {result.get('ChecksumCRC64NVME')!r}, "
            f"expected {want!r} over bytes {first}-{last}"
        )
        completed.append(
            {"PartNumber": number, "ETag": result["ETag"], "ChecksumCRC64NVME": want}
        )

    listing = s3.list_parts(Bucket=bucket, Key=target, UploadId=upload_id)
    listed = sorted((p["PartNumber"], p["Size"], p.get("ChecksumCRC64NVME"))
                    for p in listing.get("Parts", []))
    expected_parts = sorted((c["PartNumber"], ranges[c["PartNumber"]][1]
                             - ranges[c["PartNumber"]][0] + 1, c["ChecksumCRC64NVME"])
                            for c in completed)
    assert listed == expected_parts, f"ListParts reported {listed!r}, expected {expected_parts!r}"

    whole = _crc64(source)
    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=target, UploadId=upload_id, ChecksumType="FULL_OBJECT",
        ChecksumCRC64NVME=whole, MultipartUpload={"Parts": completed},
    )
    closed = (done.get("ChecksumCRC64NVME"), done.get("ChecksumType"))
    assert closed == (whole, "FULL_OBJECT"), (
        f"CompleteMultipartUpload answered checksum/type {closed!r}, expected {(whole, 'FULL_OBJECT')!r}"
    )

    head = s3.head_object(Bucket=bucket, Key=target, ChecksumMode="ENABLED")
    served = (head.get("ChecksumCRC64NVME"), head.get("ChecksumType"), head["ContentLength"])
    assert served == (whole, "FULL_OBJECT", len(source)), (
        f"HeadObject reported {served!r}, expected {(whole, 'FULL_OBJECT', len(source))!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=target)["Body"].read()
    assert body == source, (
        f"the assembled object read back {len(body)} bytes with sha256 "
        f"{hashlib.sha256(body).hexdigest()!r}, expected the {len(source)} source bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
