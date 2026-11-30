"""annotation-crc32-checksum-algorithm-is-stored-and-replaced-on-rewrite."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-crc32-checksum-algorithm-is-stored-and-replaced-on-rewrite"
GROUP = "annotations"
SERVICES = ["s3"]


def _crc32_b64(data: bytes) -> str:
    return base64.b64encode(zlib.crc32(data).to_bytes(4, "big")).decode()


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _checksums(response: dict) -> dict:
    """The algorithm-specific checksum members of a response, ChecksumType left out."""
    return {k: v for k, v in response.items() if k.startswith("Checksum") and k != "ChecksumType"}


def _clear_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket`` and then the bucket; a gone bucket is done."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An annotation written with ChecksumAlgorithm CRC32 stores the CRC32 of its payload, and
    rewriting the same name under SHA256 replaces both payload and checksum, leaving no CRC32.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-anncrc-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _clear_bucket(s3, bucket))

    key = "reports/q3.csv"
    s3.put_object(Bucket=bucket, Key=key, Body=b"region,total\nwest,12\n")
    name = "review-state"

    first = json.dumps({"state": "draft", "token": os.urandom(8).hex()}).encode()
    put1 = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=name, AnnotationPayload=first,
        ChecksumAlgorithm="CRC32",
    )
    assert put1.get("ChecksumCRC32") == _crc32_b64(first), (
        f"PutObjectAnnotation returned ChecksumCRC32={put1.get('ChecksumCRC32')!r}, "
        f"the CRC32 of the payload is {_crc32_b64(first)!r}"
    )
    read1 = s3.get_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=name, ChecksumMode="ENABLED"
    )
    body1 = read1["AnnotationPayload"].read()
    assert body1 == first, f"GetObjectAnnotation returned {body1!r}, wrote {first!r}"
    assert _checksums(read1) == {"ChecksumCRC32": _crc32_b64(first)}, (
        f"the CRC32 annotation reads back with checksums {_checksums(read1)!r}"
    )

    second = json.dumps({"state": "approved", "token": os.urandom(8).hex()}).encode()
    put2 = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=name, AnnotationPayload=second,
        ChecksumAlgorithm="SHA256",
    )
    assert put2["ETag"] != put1["ETag"], (
        f"rewriting the annotation with a different payload kept ETag {put2['ETag']!r}"
    )
    read2 = s3.get_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=name, ChecksumMode="ENABLED"
    )
    body2 = read2["AnnotationPayload"].read()
    assert body2 == second, f"after the rewrite GetObjectAnnotation returned {body2!r}"
    assert _checksums(read2) == {"ChecksumSHA256": _sha256_b64(second)}, (
        f"after the rewrite the annotation reports checksums {_checksums(read2)!r}, "
        f"expected only ChecksumSHA256={_sha256_b64(second)!r}"
    )

    pages = s3.get_paginator("list_object_annotations").paginate(Bucket=bucket, Key=key)
    names = [a.get("AnnotationName") for page in pages for a in page.get("Annotations", [])]
    assert names == [name], f"after the rewrite the object lists annotations {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
