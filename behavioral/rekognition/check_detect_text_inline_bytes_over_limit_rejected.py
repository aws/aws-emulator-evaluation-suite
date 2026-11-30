"""detect-text-inline-bytes-over-limit-rejected."""
from __future__ import annotations

import struct
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detect-text-inline-bytes-over-limit-rejected"
GROUP = "data-plane"
SERVICES = ["rekognition"]

#: Image.Bytes holds at most 5242880 bytes; a stored S3 image may be larger.
_BYTES_LIMIT = 5242880


def _grey_png(total: int) -> bytes:
    """A flat mid-grey RGB PNG of exactly ``total`` bytes: stored (level 0) pixels, padded by a tEXt
    comment so the file length can be set to the byte."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(kind + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)

    side = 1320
    header = chunk(b"IHDR", struct.pack(">IIBBBBB", side, side, 8, 2, 0, 0, 0))
    pixels = chunk(b"IDAT", zlib.compress((b"\x00" + b"\x80" * (3 * side)) * side, 0))
    head = b"\x89PNG\r\n\x1a\n" + header + pixels
    tail = chunk(b"IEND", b"")
    pad = total - len(head) - len(tail) - 12 - len(b"Comment\x00")
    assert pad >= 0, f"the unpadded PNG already holds {len(head) + len(tail) + 20} bytes"
    return head + chunk(b"tEXt", b"Comment\x00" + b" " * pad) + tail


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DetectText takes an inline Image.Bytes of exactly 5242880 bytes and refuses one byte more with
    a length ValidationException, while the same over-limit file stored in S3 is read.

    Reference: https://docs.aws.amazon.com/rekognition/latest/dg/limits.html
    """
    s3 = ctx.client("s3")
    rek = ctx.client("rekognition")
    bucket = ctx.unique_name("sim2real-behav-rektxt-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    at_limit = _grey_png(_BYTES_LIMIT)
    over = _grey_png(_BYTES_LIMIT + 1)
    assert (len(at_limit), len(over)) == (_BYTES_LIMIT, _BYTES_LIMIT + 1), (
        f"the PNGs hold {len(at_limit)} and {len(over)} bytes"
    )

    inline = rek.detect_text(Image={"Bytes": at_limit})
    assert inline["TextDetections"] == [], (
        f"the {_BYTES_LIMIT}-byte inline flat grey image yielded text: {inline['TextDetections']!r}"
    )

    got = _refusal(lambda: rek.detect_text(Image={"Bytes": over}))
    want = (
        "ValidationException",
        "1 validation error detected: Value at 'image.bytes' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_BYTES_LIMIT}",
    )
    assert got == want, f"{len(over)} inline bytes answered {got!r}, expected {want!r}"

    s3.put_object(Bucket=bucket, Key="grey.png", Body=over, ContentType="image/png")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="grey.png"), "NoSuchBucket"))
    stored = rek.detect_text(Image={"S3Object": {"Bucket": bucket, "Name": "grey.png"}})
    assert stored["TextDetections"] == [], (
        f"the stored {len(over)}-byte flat grey image yielded text: {stored['TextDetections']!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
