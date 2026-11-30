"""annotation-sha1-algorithm-digest-leaves-the-object-checksum-unchanged."""
from __future__ import annotations

import base64
import hashlib
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-sha1-algorithm-digest-leaves-the-object-checksum-unchanged"
GROUP = "object_annotations"
SERVICES = ["s3"]


def _sha1_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha1(data).digest()).decode("ascii")


def _crc32_b64(data: bytes) -> str:
    return base64.b64encode((zlib.crc32(data) & 0xFFFFFFFF).to_bytes(4, "big")).decode("ascii")


def _purge_bucket(s3, bucket: str) -> None:
    """Delete every version and marker, then the bucket; only NoSuchBucket means it is gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An annotation written with ChecksumAlgorithm SHA1 stores the SHA-1 of its own payload, while
    the parent object keeps only its CRC32 checksum and its ETag.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annsha1-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _purge_bucket(s3, bucket))

    key = "images/scan-0042.txt"
    content = b"scan 42: two pages, grayscale\n"
    obj = s3.put_object(Bucket=bucket, Key=key, Body=content, ChecksumAlgorithm="CRC32")
    assert obj.get("ChecksumCRC32") == _crc32_b64(content), (
        f"PutObject returned ChecksumCRC32={obj.get('ChecksumCRC32')!r}, "
        f"expected {_crc32_b64(content)!r}"
    )

    payload = b"classification: invoice\nconfidence: high\n"
    put = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="classifier", AnnotationPayload=payload,
        ChecksumAlgorithm="SHA1",
    )
    assert put.get("ChecksumSHA1") == _sha1_b64(payload), (
        f"PutObjectAnnotation returned ChecksumSHA1={put.get('ChecksumSHA1')!r}, "
        f"expected {_sha1_b64(payload)!r} computed over the payload"
    )

    got = s3.get_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="classifier", ChecksumMode="ENABLED"
    )
    body = got["AnnotationPayload"].read()
    assert body == payload, f"GetObjectAnnotation returned {body!r}, wrote {payload!r}"
    assert got.get("ChecksumSHA1") == _sha1_b64(payload), (
        f"the stored annotation ChecksumSHA1 is {got.get('ChecksumSHA1')!r}, "
        f"expected {_sha1_b64(payload)!r}"
    )

    head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    assert head.get("ChecksumCRC32") == _crc32_b64(content), (
        f"after annotating, the object reports ChecksumCRC32={head.get('ChecksumCRC32')!r}, "
        f"expected its own {_crc32_b64(content)!r}"
    )
    assert "ChecksumSHA1" not in head, (
        f"the object picked up the annotation's SHA-1: ChecksumSHA1={head.get('ChecksumSHA1')!r}"
    )
    assert head["ETag"] == obj["ETag"], (
        f"annotating changed the object ETag from {obj['ETag']!r} to {head['ETag']!r}"
    )
    data = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert data == content, f"the object body became {data!r} after it was annotated"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
