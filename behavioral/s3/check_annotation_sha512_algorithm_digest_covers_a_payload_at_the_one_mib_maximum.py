"""annotation-sha512-algorithm-digest-covers-a-payload-at-the-one-mib-maximum."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-sha512-algorithm-digest-covers-a-payload-at-the-one-mib-maximum"
GROUP = "object_annotations"
SERVICES = ["s3"]

_MAX_PAYLOAD = 1024 * 1024


def _sha512_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha512(data).digest()).decode("ascii")


def _payload(size: int) -> bytes:
    """Deterministic UTF-8 text of exactly ``size`` bytes, varying line by line."""
    lines = []
    total = 0
    n = 0
    while total < size:
        line = f"row {n:07d} amount {(n * 37) % 10007:05d}\n".encode()
        lines.append(line)
        total += len(line)
        n += 1
    return b"".join(lines)[:size]


def _clear_bucket(s3, bucket: str) -> None:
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
    """An annotation of exactly 1 MiB written with ChecksumAlgorithm SHA512 is accepted, and S3
    stores and returns the SHA-512 of the whole payload beside the full payload bytes.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annsha512-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _clear_bucket(s3, bucket))

    key = "ledgers/2024.parquet"
    s3.put_object(Bucket=bucket, Key=key, Body=b"PAR1")

    payload = _payload(_MAX_PAYLOAD)
    assert len(payload) == _MAX_PAYLOAD, f"built a {len(payload)}-byte payload"
    expected = _sha512_b64(payload)

    put = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="lineage", AnnotationPayload=payload,
        ChecksumAlgorithm="SHA512",
    )
    assert put.get("ChecksumSHA512") == expected, (
        f"PutObjectAnnotation returned ChecksumSHA512={put.get('ChecksumSHA512')!r}, "
        f"expected {expected!r} over the {_MAX_PAYLOAD}-byte payload"
    )

    got = s3.get_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="lineage", ChecksumMode="ENABLED"
    )
    body = got["AnnotationPayload"].read()
    assert len(body) == _MAX_PAYLOAD, f"GetObjectAnnotation returned {len(body)} bytes"
    assert got["ContentLength"] == _MAX_PAYLOAD, (
        f"GetObjectAnnotation reported ContentLength {got['ContentLength']!r}"
    )
    assert _sha512_b64(body) == expected, "the returned payload bytes differ from those written"
    assert got.get("ChecksumSHA512") == expected, (
        f"the stored ChecksumSHA512 is {got.get('ChecksumSHA512')!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
