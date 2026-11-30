"""annotation-put-rejected-for-two-checksum-headers."""
from __future__ import annotations

import base64
import hashlib
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-put-rejected-for-two-checksum-headers"
GROUP = "object_annotations"
SERVICES = ["s3"]


def _crc32(data: bytes) -> str:
    return base64.b64encode((zlib.crc32(data) & 0xFFFFFFFF).to_bytes(4, "big")).decode("ascii")


def _sha1(data: bytes) -> str:
    return base64.b64encode(hashlib.sha1(data).digest()).decode("ascii")


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An annotation carries one payload checksum: a put sending CRC32 and SHA1 together is refused
    and stores nothing, though each of the two correct values alone is accepted.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-anntwo-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    key = "builds/artifact.tar"
    s3.put_object(Bucket=bucket, Key=key, Body=b"artifact bytes")
    payload = b"build 4182 passed the release gate"

    got = _refusal(lambda: s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="gate", AnnotationPayload=payload,
        ChecksumCRC32=_crc32(payload), ChecksumSHA1=_sha1(payload),
    ))
    assert got == ("InvalidRequest", "Expecting a single x-amz-checksum- header. "
                   "Multiple checksum Types are not allowed."), (
        f"two checksum headers were answered {got!r}"
    )

    absent = _refusal(lambda: s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="gate"))
    assert absent == ("NoSuchAnnotation", "The specified annotation does not exist."), (
        f"reading the refused annotation gave {absent!r}"
    )

    for name, member, value in (("gate-crc32", "ChecksumCRC32", _crc32(payload)),
                                ("gate-sha1", "ChecksumSHA1", _sha1(payload))):
        s3.put_object_annotation(
            Bucket=bucket, Key=key, AnnotationName=name, AnnotationPayload=payload, **{member: value}
        )
        stored = s3.get_object_annotation(
            Bucket=bucket, Key=key, AnnotationName=name, ChecksumMode="ENABLED"
        )
        assert stored["AnnotationPayload"].read() == payload, f"annotation {name!r} lost its payload"
        assert stored.get(member) == value, (
            f"annotation {name!r} reports {member}={stored.get(member)!r}, expected {value!r}"
        )

    names = {a["AnnotationName"] for a in
             s3.list_object_annotations(Bucket=bucket, Key=key).get("Annotations", [])}
    assert names == {"gate-crc32", "gate-sha1"}, f"the object lists annotations {sorted(names)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
