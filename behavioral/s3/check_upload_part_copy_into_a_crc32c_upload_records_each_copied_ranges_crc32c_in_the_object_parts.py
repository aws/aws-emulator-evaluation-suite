"""upload-part-copy-into-a-crc32c-upload-records-each-copied-ranges-crc32c-in-the-object-parts."""
from __future__ import annotations

import base64
import hashlib
import re

from awscrt.checksums import crc32c
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-into-a-crc32c-upload-records-each-copied-ranges-crc32c-in-the-object-parts"
GROUP = "multipart_checksums"
SERVICES = ["s3"]

_MIB = 1024 * 1024
_FIRST_LEN = 5 * _MIB
_SECOND_LEN = 98_765


def _pseudo_bytes(seed: str, size: int) -> bytes:
    """Repeatable content of ``size`` bytes, built from chained SHA-256 blocks."""
    out = bytearray()
    block = seed.encode()
    while len(out) < size:
        block = hashlib.sha256(block).digest()
        out += block
    return bytes(out[:size])


def _raw_crc32c(data: bytes) -> bytes:
    return crc32c(data).to_bytes(4, "big")


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _drop(s3, bucket: str) -> None:
    """Abort any open upload, delete the objects and the bucket; NoSuchBucket alone means done."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _abort_upload(s3, bucket: str, key: str, upload_id: str) -> None:
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Parts copied into a CRC32C upload each get the CRC32C of their copied range; the object then
    lists those per-part values, reports their composite checksum, and serves each one per part.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-upc32c-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _drop(s3, b))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "multipart-checksums"}]}
    )

    origin_key = "raw/archive.dat"
    origin = _pseudo_bytes("archive-seed", _FIRST_LEN + _SECOND_LEN)
    s3.put_object(Bucket=bucket, Key=origin_key, Body=origin)

    key = "rebuilt/archive.dat"
    upload = s3.create_multipart_upload(Bucket=bucket, Key=key, ChecksumAlgorithm="CRC32C")
    upload_id = upload["UploadId"]
    ctx.on_cleanup(lambda u=upload_id: _abort_upload(s3, bucket, key, u))
    assert isinstance(upload_id, str) and re.fullmatch(r"[!-~]+", upload_id), (
        f"CreateMultipartUpload answered an UploadId of type {type(upload_id).__name__} "
        f"and length {len(upload_id) if isinstance(upload_id, str) else 0}, expected a non-empty opaque token"
    )

    spans = [(1, 0, _FIRST_LEN - 1), (2, _FIRST_LEN, len(origin) - 1)]
    part_sums = {}
    parts = []
    for number, start, end in spans:
        copied = s3.upload_part_copy(
            Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number,
            CopySource={"Bucket": bucket, "Key": origin_key},
            CopySourceRange=f"bytes={start}-{end}",
        )["CopyPartResult"]
        raw = _raw_crc32c(origin[start:end + 1])
        part_sums[number] = (raw, end - start + 1)
        got = copied.get("ChecksumCRC32C")
        assert got == _b64(raw), (
            f"UploadPartCopy part {number} answered ChecksumCRC32C {got!r}, expected {_b64(raw)!r}"
        )
        parts.append({"PartNumber": number, "ETag": copied["ETag"], "ChecksumCRC32C": got})

    of_parts = _b64(_raw_crc32c(b"".join(part_sums[n][0] for n in (1, 2))))
    composite = f"{of_parts}-2"
    finished = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload={"Parts": parts}
    )
    seen = (finished.get("ChecksumCRC32C"), finished.get("ChecksumType"))
    assert seen == (composite, "COMPOSITE"), (
        f"CompleteMultipartUpload answered {seen!r}, expected {(composite, 'COMPOSITE')!r}"
    )

    attrs = s3.get_object_attributes(
        Bucket=bucket, Key=key, ObjectAttributes=["Checksum", "ObjectParts", "ObjectSize"]
    )
    summary = (attrs.get("Checksum", {}).get("ChecksumCRC32C"),
               attrs.get("Checksum", {}).get("ChecksumType"),
               attrs.get("ObjectParts", {}).get("TotalPartsCount"), attrs.get("ObjectSize"))
    # GetObjectAttributes reports the checksum of checksums without the "-<parts>" suffix.
    assert summary == (of_parts, "COMPOSITE", 2, len(origin)), (
        f"GetObjectAttributes summary {summary!r}, expected {(of_parts, 'COMPOSITE', 2, len(origin))!r}"
    )
    reported = sorted((p["PartNumber"], p.get("ChecksumCRC32C"), p["Size"])
                      for p in attrs["ObjectParts"].get("Parts", []))
    wanted = sorted((n, _b64(raw), size) for n, (raw, size) in part_sums.items())
    assert reported == wanted, f"ObjectParts listed {reported!r}, expected {wanted!r}"

    for number, start, end in spans:
        served = s3.get_object(Bucket=bucket, Key=key, PartNumber=number, ChecksumMode="ENABLED")
        chunk = served["Body"].read()
        assert chunk == origin[start:end + 1], (
            f"part {number} read back {len(chunk)} bytes, expected the {end - start + 1} bytes "
            f"copied from offset {start}"
        )
        want = _b64(part_sums[number][0])
        assert served.get("ChecksumCRC32C") == want, (
            f"GetObject part {number} reported ChecksumCRC32C {served.get('ChecksumCRC32C')!r}, "
            f"expected {want!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
