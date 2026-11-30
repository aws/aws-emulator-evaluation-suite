"""annotation-payload-checksums-echo-on-get-with-checksum-mode."""
from __future__ import annotations

import base64
import hashlib
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-payload-checksums-echo-on-get-with-checksum-mode"
GROUP = "object_annotations"
SERVICES = ["s3"]


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _digest(algorithm: str, data: bytes) -> str:
    """The base64 checksum S3 expects in x-amz-checksum-<algorithm> for ``data``."""
    if algorithm == "CRC32":
        return _b64((zlib.crc32(data) & 0xFFFFFFFF).to_bytes(4, "big"))
    return _b64(hashlib.new(algorithm.lower(), data).digest())


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Each annotation keeps the payload checksum it was written with: PutObjectAnnotation echoes it
    and GetObjectAnnotation with ChecksumMode ENABLED returns it beside the exact payload bytes.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annsum-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    key = "ledger/entry.json"
    s3.put_object(Bucket=bucket, Key=key, Body=b'{"entry": 1}')

    written = {}
    for algorithm in ("CRC32", "SHA1", "SHA256", "SHA512", "MD5"):
        name = f"digest-{algorithm.lower()}"
        payload = f"reviewed with {algorithm} at stage {len(written) + 1}".encode()
        value = _digest(algorithm, payload)
        put = s3.put_object_annotation(
            Bucket=bucket, Key=key, AnnotationName=name, AnnotationPayload=payload,
            **{f"Checksum{algorithm}": value},
        )
        echoed = put.get(f"Checksum{algorithm}")
        assert echoed == value, (
            f"PutObjectAnnotation {name!r} echoed Checksum{algorithm}={echoed!r}, sent {value!r}"
        )
        written[name] = (algorithm, payload, value)

    for name, (algorithm, payload, value) in written.items():
        got = s3.get_object_annotation(
            Bucket=bucket, Key=key, AnnotationName=name, ChecksumMode="ENABLED"
        )
        body = got["AnnotationPayload"].read()
        assert body == payload, f"annotation {name!r} returned {body!r}, expected {payload!r}"
        stored = got.get(f"Checksum{algorithm}")
        assert stored == value, (
            f"GetObjectAnnotation {name!r} returned Checksum{algorithm}={stored!r}, "
            f"expected {value!r} computed over the payload"
        )

    listed = s3.list_object_annotations(Bucket=bucket, Key=key)
    names = sorted(a["AnnotationName"] for a in listed.get("Annotations", []))
    assert names == sorted(written), f"ListObjectAnnotations named {names!r}, wrote {sorted(written)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
