"""annotation-with-a-crc32-of-other-bytes-rejected."""
from __future__ import annotations

import base64
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-with-a-crc32-of-other-bytes-rejected"
GROUP = "object_annotations"
SERVICES = ["s3"]


def _crc32_b64(data: bytes) -> str:
    """Base64 of the big-endian CRC-32 (ISO-HDLC) of ``data``."""
    return base64.b64encode(zlib.crc32(data).to_bytes(4, "big")).decode("ascii")


def _refused(call) -> tuple:
    """``(code, message)`` from the ClientError ``call`` raises; raises if it succeeds."""
    try:
        outcome = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, the call returned {outcome!r}")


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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """S3 recomputes the CRC32 of an annotation payload: a CRC32 of different bytes is refused with
    BadDigest, no annotation lands and the object's ETag holds, and the true CRC32 is then stored.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-anncrc-")
    config = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **config)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "inbound/manifest-0007.json"
    etag = s3.put_object(Bucket=bucket, Key=key, Body=b'{"pallets": 14, "dock": "B"}')["ETag"]

    note = b"inspected: seal intact, count verified"
    decoy = b"inspected: seal broken, count short"
    right, wrong = _crc32_b64(note), _crc32_b64(decoy)
    assert right != wrong, f"the two payloads share the CRC32 {right!r}; choose other bytes"

    reviewer = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="reviewer", AnnotationPayload=b"dock lead",
        ChecksumCRC32=_crc32_b64(b"dock lead"),
    )
    assert reviewer.get("ChecksumCRC32") == _crc32_b64(b"dock lead"), (
        f"the control annotation answered ChecksumCRC32={reviewer.get('ChecksumCRC32')!r}, "
        f"expected {_crc32_b64(b'dock lead')!r}"
    )

    got = _refused(lambda: s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="inspection", AnnotationPayload=note,
        ChecksumCRC32=wrong,
    ))
    want = ("BadDigest", "The CRC32 you specified did not match the calculated checksum.")
    assert got == want, f"a payload sent with another payload's CRC32 was answered {got!r}, want {want!r}"

    missing = _refused(lambda: s3.get_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="inspection"))
    absent = ("NoSuchAnnotation", "The specified annotation does not exist.")
    assert missing == absent, f"reading the refused annotation answered {missing!r}, want {absent!r}"
    page = s3.list_object_annotations(Bucket=bucket, Key=key)
    listed = sorted(a["AnnotationName"] for a in page.get("Annotations", []))
    assert listed == ["reviewer"], f"after the refusal the object lists annotations {listed!r}, want ['reviewer']"
    head = s3.head_object(Bucket=bucket, Key=key)
    assert head["ETag"] == etag, f"the object's ETag moved from {etag!r} to {head['ETag']!r}"

    accepted = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="inspection", AnnotationPayload=note,
        ChecksumCRC32=right,
    )
    assert accepted.get("ChecksumCRC32") == right, (
        f"the corrected write answered ChecksumCRC32={accepted.get('ChecksumCRC32')!r}, want {right!r}"
    )
    stored = s3.get_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="inspection", ChecksumMode="ENABLED")
    body = stored["AnnotationPayload"].read()
    assert body == note, f"the stored annotation reads {body!r}, expected {note!r}"
    assert stored.get("ChecksumCRC32") == right, (
        f"the stored annotation reports ChecksumCRC32={stored.get('ChecksumCRC32')!r}, want {right!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
