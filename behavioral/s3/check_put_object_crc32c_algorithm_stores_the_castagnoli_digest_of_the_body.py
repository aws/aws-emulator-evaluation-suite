"""put-object-crc32c-algorithm-stores-the-castagnoli-digest-of-the-body."""
from __future__ import annotations

import base64
import zlib

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-crc32c-algorithm-stores-the-castagnoli-digest-of-the-body"
GROUP = "checksums"
SERVICES = ["s3"]

_REFLECTED_POLY = 0x82F63B78


def _castagnoli(data: bytes) -> str:
    """Base64 of the big-endian CRC-32C of ``data``, computed bit by bit."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (_REFLECTED_POLY if crc & 1 else 0)
    return base64.b64encode((crc ^ 0xFFFFFFFF).to_bytes(4, "big")).decode("ascii")


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete each object of the unversioned bucket, then the bucket."""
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
    """PutObject with ChecksumAlgorithm CRC32C stores the CRC-32C of the body as a full-object
    checksum, served by HeadObject, GetObject and GetObjectAttributes, and only when asked for.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-putc32c-")
    config = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **config)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "telemetry/turbine-9/2026-week-49.csv"
    body = b"".join(b"%04d,rpm=%d,temp=%d\n" % (i, 1400 + 7 * i, 60 + i % 9) for i in range(300))
    expected = _castagnoli(body)
    crc32 = base64.b64encode(zlib.crc32(body).to_bytes(4, "big")).decode("ascii")
    assert expected != crc32, f"the body's CRC-32C equals its CRC-32 {crc32!r}; choose other bytes"

    put = s3.put_object(Bucket=bucket, Key=key, Body=body, ChecksumAlgorithm="CRC32C")
    assert put.get("ChecksumCRC32C") == expected, (
        f"PutObject answered ChecksumCRC32C={put.get('ChecksumCRC32C')!r}, the body's CRC-32C is {expected!r}"
    )
    assert put.get("ChecksumType") == "FULL_OBJECT", (
        f"PutObject answered ChecksumType={put.get('ChecksumType')!r}, expected 'FULL_OBJECT'"
    )

    plain = s3.head_object(Bucket=bucket, Key=key)
    unasked = sorted(k for k in plain if k.startswith("Checksum"))
    assert unasked == [], f"HeadObject without ChecksumMode returned {unasked!r}"

    head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    seen = (head.get("ChecksumCRC32C"), head.get("ChecksumType"), head["ContentLength"])
    assert seen == (expected, "FULL_OBJECT", len(body)), (
        f"HeadObject with ChecksumMode answered {seen!r}, want {(expected, 'FULL_OBJECT', len(body))!r}"
    )
    others = sorted(k for k in head if k.startswith("Checksum") and k not in ("ChecksumCRC32C", "ChecksumType"))
    assert others == [], f"HeadObject reported checksums of other algorithms: {others!r}"

    unasking = ctx.client("s3", config=Config(response_checksum_validation="when_required"))
    bare = unasking.get_object(Bucket=bucket, Key=key)
    bare_body = bare["Body"].read()
    assert bare_body == body, f"GetObject returned {len(bare_body)} bytes that differ from the {len(body)} written"
    bare_sums = sorted(k for k in bare if k.startswith("Checksum"))
    assert bare_sums == [], f"GetObject without ChecksumMode returned {bare_sums!r}, want []"

    sized = s3.get_object_attributes(Bucket=bucket, Key=key, ObjectAttributes=["ObjectSize"])
    assert sized.get("ObjectSize") == len(body), (
        f"GetObjectAttributes answered ObjectSize={sized.get('ObjectSize')!r}, want {len(body)!r}"
    )
    sized_sums = sorted(k for k in sized if k.startswith("Checksum"))
    assert sized_sums == [], f"GetObjectAttributes for ObjectSize alone returned {sized_sums!r}, want []"

    got = s3.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    data = got["Body"].read()
    assert data == body, f"GetObject returned {len(data)} bytes that differ from the {len(body)} written"
    assert got.get("ChecksumCRC32C") == expected, (
        f"GetObject answered ChecksumCRC32C={got.get('ChecksumCRC32C')!r}, want {expected!r}"
    )

    attrs = s3.get_object_attributes(Bucket=bucket, Key=key, ObjectAttributes=["Checksum", "ObjectSize"])
    summary = (attrs.get("Checksum", {}).get("ChecksumCRC32C"), attrs.get("Checksum", {}).get("ChecksumType"),
               attrs.get("ObjectSize"))
    assert summary == (expected, "FULL_OBJECT", len(body)), (
        f"GetObjectAttributes answered {summary!r}, want {(expected, 'FULL_OBJECT', len(body))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
