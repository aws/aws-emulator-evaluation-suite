"""put-object-sha512-checksum-algorithm-round-trips."""
from __future__ import annotations

import base64
import hashlib
import os

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-sha512-checksum-algorithm-round-trips"
GROUP = "checksums"
SERVICES = ["s3"]


def _sha512_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha512(data).digest()).decode()


def _empty_and_delete(s3, bucket: str) -> None:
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
    """An object written with ChecksumAlgorithm SHA512 stores the SHA-512 of its bytes as a
    full-object checksum, and HeadObject, GetObject and GetObjectAttributes all report that value.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-sha512-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))

    key = "archive/ledger.bin"
    body = b"ledger block " + os.urandom(48).hex().encode()
    expected = _sha512_b64(body)

    put = s3.put_object(Bucket=bucket, Key=key, Body=body, ChecksumAlgorithm="SHA512")
    assert put.get("ChecksumSHA512") == expected, (
        f"PutObject returned ChecksumSHA512={put.get('ChecksumSHA512')!r}, "
        f"the SHA-512 of the body is {expected!r}"
    )
    assert put.get("ChecksumType") == "FULL_OBJECT", (
        f"PutObject returned ChecksumType={put.get('ChecksumType')!r}, expected 'FULL_OBJECT'"
    )

    head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    assert head.get("ChecksumSHA512") == expected, (
        f"HeadObject reported ChecksumSHA512={head.get('ChecksumSHA512')!r}, expected {expected!r}"
    )
    others = sorted(k for k in head if k.startswith("Checksum") and k not in
                    ("ChecksumSHA512", "ChecksumType"))
    assert others == [], f"HeadObject reported other checksums beside SHA512: {others!r}"

    got = s3.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    data = got["Body"].read()
    assert data == body, f"GetObject returned {len(data)} bytes that differ from the {len(body)} written"
    assert got.get("ChecksumSHA512") == expected, (
        f"GetObject reported ChecksumSHA512={got.get('ChecksumSHA512')!r}, expected {expected!r}"
    )

    attrs = s3.get_object_attributes(Bucket=bucket, Key=key, ObjectAttributes=["Checksum"])
    checksum = attrs.get("Checksum", {})
    assert checksum.get("ChecksumSHA512") == expected, (
        f"GetObjectAttributes reported Checksum={checksum!r}, expected ChecksumSHA512={expected!r}"
    )
    assert checksum.get("ChecksumType") == "FULL_OBJECT", (
        f"GetObjectAttributes reported ChecksumType={checksum.get('ChecksumType')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
