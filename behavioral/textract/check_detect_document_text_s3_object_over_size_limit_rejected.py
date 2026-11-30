"""detect-document-text-s3-object-over-size-limit-rejected."""
from __future__ import annotations

import struct
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detect-document-text-s3-object-over-size-limit-rejected"
GROUP = "sync-data-plane"
SERVICES = ["textract", "s3"]

# Synchronous operations accept an S3 document of at most 10 MB (10485760 bytes).
_LIMIT = 10 * 1024 * 1024


def _png_of_size(total: int) -> bytes:
    """A white 32x32 grayscale PNG grown to exactly ``total`` bytes by a comment chunk."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(kind + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)

    scanlines = (b"\x00" + b"\xff" * 32) * 32
    head = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 32, 32, 8, 0, 0, 0, 0))
    head += chunk(b"IDAT", zlib.compress(scanlines))
    tail = chunk(b"IEND", b"")
    keyword = b"Comment\x00"
    filler = total - len(head) - len(tail) - 12 - len(keyword)
    assert filler >= 0, f"cannot build a {total}-byte PNG"
    image = head + chunk(b"tEXt", keyword + b"x" * filler) + tail
    assert len(image) == total, f"built {len(image)} bytes, wanted {total}"
    return image


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _pages(answer: dict) -> list:
    return [b for b in answer["Blocks"] if b["BlockType"] == "PAGE"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DetectDocumentText reads an S3 image of exactly 10485760 bytes, refuses one byte more with
    DocumentTooLargeException naming the object's size, and reads the same key again once shrunk.
    """
    s3 = ctx.client("s3")
    textract = ctx.client("textract")
    bucket = ctx.unique_name("sim2real-txsize-").lower()
    key = "scan/page.png"

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    s3.put_object(Bucket=bucket, Key=key, Body=_png_of_size(_LIMIT))
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))
    document = {"S3Object": {"Bucket": bucket, "Name": key}}

    at_limit = textract.detect_document_text(Document=document)
    assert len(_pages(at_limit)) == 1, (
        f"an image of exactly {_LIMIT} bytes gave PAGE blocks {_pages(at_limit)!r}, expected one"
    )
    assert at_limit["DocumentMetadata"]["Pages"] == 1, (
        f"DocumentMetadata at the limit was {at_limit['DocumentMetadata']!r}"
    )

    s3.put_object(Bucket=bucket, Key=key, Body=_png_of_size(_LIMIT + 1))
    got = _refusal(lambda: textract.detect_document_text(Document=document))
    assert got == (
        "DocumentTooLargeException",
        f"S3 object size {_LIMIT + 1} is more than the maximum limit {_LIMIT}",
    ), f"an image one byte over the limit was refused with {got!r}"

    s3.put_object(Bucket=bucket, Key=key, Body=_png_of_size(_LIMIT))
    again = textract.detect_document_text(Document=document)
    assert len(_pages(again)) == 1 and again["DocumentMetadata"]["Pages"] == 1, (
        f"the same key shrunk back to the limit read as {again['DocumentMetadata']!r} with "
        f"{len(_pages(again))} PAGE block(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
