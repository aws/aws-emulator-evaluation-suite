"""annotation-crc32c-algorithm-digest-follows-an-overwritten-payload."""
from __future__ import annotations

import base64

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-crc32c-algorithm-digest-follows-an-overwritten-payload"
GROUP = "object_annotations"
SERVICES = ["s3"]


def _crc32c_b64(data: bytes) -> str:
    """Castagnoli CRC (reflected polynomial 0x82F63B78) as S3's base64 big-endian form."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return base64.b64encode((crc ^ 0xFFFFFFFF).to_bytes(4, "big")).decode("ascii")


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every version and marker, then the bucket; only NoSuchBucket means it is gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _read(s3, bucket: str, key: str, name: str) -> tuple[bytes, str | None]:
    got = s3.get_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=name, ChecksumMode="ENABLED"
    )
    return got["AnnotationPayload"].read(), got.get("ChecksumCRC32C")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An annotation written with ChecksumAlgorithm CRC32C stores the CRC32C of its payload, and
    overwriting the same annotation name replaces both the payload and that stored digest.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-anncrc32c-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))

    key = "reports/quarterly.csv"
    s3.put_object(Bucket=bucket, Key=key, Body=b"region,total\nwest,41\n")

    first = b'{"status": "draft", "owner": "finance"}'
    put1 = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="review", AnnotationPayload=first,
        ChecksumAlgorithm="CRC32C",
    )
    assert put1.get("ChecksumCRC32C") == _crc32c_b64(first), (
        f"PutObjectAnnotation returned ChecksumCRC32C={put1.get('ChecksumCRC32C')!r}, "
        f"expected {_crc32c_b64(first)!r} computed over the payload"
    )
    body, stored = _read(s3, bucket, key, "review")
    assert body == first, f"GetObjectAnnotation returned {body!r}, wrote {first!r}"
    assert stored == _crc32c_b64(first), (
        f"the stored ChecksumCRC32C is {stored!r}, expected {_crc32c_b64(first)!r}"
    )

    second = b'{"status": "approved", "owner": "finance", "approver": "audit"}'
    put2 = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="review", AnnotationPayload=second,
        ChecksumAlgorithm="CRC32C",
    )
    assert put2.get("ChecksumCRC32C") == _crc32c_b64(second), (
        f"the overwrite returned ChecksumCRC32C={put2.get('ChecksumCRC32C')!r}, "
        f"expected {_crc32c_b64(second)!r}"
    )
    body, stored = _read(s3, bucket, key, "review")
    assert body == second, f"after the overwrite GetObjectAnnotation returned {body!r}"
    assert stored == _crc32c_b64(second), (
        f"after the overwrite the stored ChecksumCRC32C is {stored!r}, expected "
        f"{_crc32c_b64(second)!r}, not the first payload's {_crc32c_b64(first)!r}"
    )

    listed = s3.list_object_annotations(Bucket=bucket, Key=key)
    names = [a["AnnotationName"] for a in listed["Annotations"]]
    assert names == ["review"], f"ListObjectAnnotations named {names!r}, expected one 'review'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
