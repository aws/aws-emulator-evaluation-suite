"""object-annotation-payload-over-one-mib-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-annotation-payload-over-one-mib-rejected"
GROUP = "object_annotations"
SERVICES = ["s3"]

_ONE_MIB = 1024 * 1024
_OVERSIZE_REFUSED = ("EntityTooLarge", "Your proposed upload exceeds the maximum allowed size")
_MISSING_NOTE = ("NoSuchAnnotation", "The specified annotation does not exist.")


def _text_of(size: int, seed: str) -> bytes:
    """ASCII bytes of exactly ``size``, varied per position so a truncation or splice is visible."""
    out = bytearray()
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(f"{seed}:{counter}".encode()).hexdigest().encode()
        counter += 1
    return bytes(out[:size])


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        body = exc.response.get("Error", {})
        return body.get("Code"), body.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket; raises on any other error."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An annotation payload of exactly 1 MiB is stored and read back byte for byte, one byte more is
    refused with EntityTooLarge, and the refusal leaves the stored payload and the name set unchanged.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annsize-")
    s3.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "LocationConstraint": ctx.region,
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        },
    )
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))

    key = "scans/page-0001.tif"
    s3.put_object(Bucket=bucket, Key=key, Body=b"II*\x00scan")

    at_limit = _text_of(_ONE_MIB, "limit")
    s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="ocr-text", AnnotationPayload=at_limit)
    read = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="ocr-text")
    stored = read["AnnotationPayload"].read()
    assert len(stored) == _ONE_MIB, f"1 MiB payload read back as {len(stored)} bytes"
    assert hashlib.sha256(stored).hexdigest() == hashlib.sha256(at_limit).hexdigest(), (
        "1 MiB payload read back with different content than was written"
    )

    over = _text_of(_ONE_MIB + 1, "over")
    fresh = _refusal(
        lambda: s3.put_object_annotation(
            Bucket=bucket, Key=key, AnnotationName="ocr-text-full", AnnotationPayload=over
        )
    )
    assert fresh == _OVERSIZE_REFUSED, (
        f"1 MiB + 1 byte on a new name: expected {_OVERSIZE_REFUSED!r}, got {fresh!r}"
    )
    missing = _refusal(
        lambda: s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="ocr-text-full")
    )
    assert missing == _MISSING_NOTE, f"oversized annotation must not exist: expected {_MISSING_NOTE!r}, got {missing!r}"

    replace = _refusal(
        lambda: s3.put_object_annotation(
            Bucket=bucket, Key=key, AnnotationName="ocr-text", AnnotationPayload=over
        )
    )
    assert replace == _OVERSIZE_REFUSED, (
        f"1 MiB + 1 byte over an existing name: expected {_OVERSIZE_REFUSED!r}, got {replace!r}"
    )
    again = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="ocr-text")["AnnotationPayload"].read()
    assert hashlib.sha256(again).hexdigest() == hashlib.sha256(at_limit).hexdigest(), (
        f"refused overwrite altered the stored payload (now {len(again)} bytes)"
    )

    listing = s3.list_object_annotations(Bucket=bucket, Key=key)
    names = sorted(a["AnnotationName"] for a in listing["Annotations"])
    assert names == ["ocr-text"], f"object annotations after the refusals were {names!r}, expected ['ocr-text']"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
