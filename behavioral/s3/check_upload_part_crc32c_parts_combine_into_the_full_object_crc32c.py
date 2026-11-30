"""upload-part-crc32c-parts-combine-into-the-full-object-crc32c."""

from __future__ import annotations

import base64
import random

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-crc32c-parts-combine-into-the-full-object-crc32c"
GROUP = "checksums"
SERVICES = ["s3"]


def _table() -> list[int]:
    rows = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
        rows.append(c)
    return rows


_CRC32C = _table()


def _crc32c(data: bytes) -> str:
    """Base64 of the big-endian CRC-32C (Castagnoli) of ``data``, computed locally."""
    c = 0xFFFFFFFF
    for b in data:
        c = _CRC32C[(c ^ b) & 0xFF] ^ (c >> 8)
    return base64.b64encode((c ^ 0xFFFFFFFF).to_bytes(4, "big")).decode()


def _gone(fn, *codes: str):
    """Run ``fn`` as teardown; only the named not-found codes mean it is already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _empty_and_drop(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """UploadPart with CRC32C stores each part's checksum, which ListParts reports, and a FULL_OBJECT
    upload completes with the CRC32C of the whole object's bytes that HeadObject reports again.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-c32c-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone(lambda: _empty_and_drop(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "archive/frames.dat"
    started = s3.create_multipart_upload(
        Bucket=bucket, Key=key, ChecksumAlgorithm="CRC32C", ChecksumType="FULL_OBJECT"
    )
    upload_id = started["UploadId"]
    ctx.on_cleanup(
        _gone(lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id), "NoSuchUpload")
    )
    seen = (started.get("ChecksumAlgorithm"), started.get("ChecksumType"))
    assert seen == ("CRC32C", "FULL_OBJECT"), f"CreateMultipartUpload answered {seen!r}"

    rng = random.Random(CHECK)
    bodies = [rng.randbytes(5 * 1024 * 1024), rng.randbytes(5 * 1024 * 1024), rng.randbytes(777)]
    sums = [_crc32c(b) for b in bodies]
    parts = []
    for number, (body, crc) in enumerate(zip(bodies, sums), start=1):
        out = s3.upload_part(
            Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number, Body=body,
            ChecksumAlgorithm="CRC32C", ChecksumCRC32C=crc,
        )
        assert out.get("ChecksumCRC32C") == crc, (
            f"part {number} ChecksumCRC32C {out.get('ChecksumCRC32C')!r}, expected {crc!r}"
        )
        parts.append({"PartNumber": number, "ETag": out["ETag"], "ChecksumCRC32C": crc})

    listed = {}
    for page in s3.get_paginator("list_parts").paginate(Bucket=bucket, Key=key, UploadId=upload_id):
        for p in page.get("Parts", []):
            listed[p["PartNumber"]] = (p.get("ChecksumCRC32C"), p["Size"])
    want = {n: (crc, len(b)) for n, (b, crc) in enumerate(zip(bodies, sums), start=1)}
    assert listed == want, f"ListParts (checksum, size) {listed!r}, expected {want!r}"

    # No whole-object value is sent: S3 must derive it from the parts it stored.
    whole = b"".join(bodies)
    expected = _crc32c(whole)
    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload={"Parts": parts}
    )
    seen = (done.get("ChecksumCRC32C"), done.get("ChecksumType"))
    assert seen == (expected, "FULL_OBJECT"), (
        f"CompleteMultipartUpload checksum {seen!r}, expected {(expected, 'FULL_OBJECT')!r}"
    )

    head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    seen = (head.get("ChecksumCRC32C"), head.get("ChecksumType"), head["ContentLength"])
    assert seen == (expected, "FULL_OBJECT", len(whole)), (
        f"HeadObject (checksum, type, length) {seen!r}, expected {(expected, 'FULL_OBJECT', len(whole))!r}"
    )
    data = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert data == whole, f"object reads {len(data)} bytes, expected the {len(whole)} uploaded"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
