"""analyze-document-s3-object-over-size-limit-rejected."""
from __future__ import annotations

import struct
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "analyze-document-s3-object-over-size-limit-rejected"
GROUP = "document-limits"
SERVICES = ["textract", "s3"]

# Synchronous operations accept a document of at most 10 MB (10485760 bytes) in memory.
SYNC_LIMIT_BYTES = 10 * 1024 * 1024


def _png_chunk(kind: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(kind + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", crc)


def _padded_png(total_size: int) -> bytes:
    """A small, valid grayscale PNG whose file is exactly ``total_size`` bytes long.

    The padding sits in a tEXt comment chunk, so the decoded image stays tiny and only the
    stored size differs between the accepted and the refused object.
    """
    width, height = 48, 24
    rows = b"".join(b"\x00" + bytes([230]) * width for _ in range(height))
    head = b"\x89PNG\r\n\x1a\n" + _png_chunk(
        b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    )
    tail = _png_chunk(b"IDAT", zlib.compress(rows, 9)) + _png_chunk(b"IEND", b"")
    keyword = b"Comment\x00"
    filler = total_size - len(head) - len(tail) - 12 - len(keyword)
    assert filler > 0, f"cannot pad a PNG to {total_size} bytes"
    body = head + _png_chunk(b"tEXt", keyword + b" " * filler) + tail
    assert len(body) == total_size, f"padded PNG is {len(body)} bytes, wanted {total_size}"
    return body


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
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    pages = answer.get("DocumentMetadata")
    raise AssertionError(f"the over-limit document was analyzed instead of refused: {pages!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """AnalyzeDocument reads an S3 object of exactly 10485760 bytes, and refuses one byte more
    with DocumentTooLargeException naming the object's size and the synchronous limit.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/limits-document.html
    """
    s3 = ctx.client("s3")
    textract = ctx.client("textract")
    bucket = ctx.unique_name("sim2real-txsize-").lower()

    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    create_bucket = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_bucket["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_bucket)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    at_limit_key = "at-limit.png"
    over_key = "over-limit.png"
    s3.put_object(Bucket=bucket, Key=at_limit_key, Body=_padded_png(SYNC_LIMIT_BYTES))
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=at_limit_key)))
    s3.put_object(Bucket=bucket, Key=over_key, Body=_padded_png(SYNC_LIMIT_BYTES + 1))
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=over_key)))

    stored = s3.head_object(Bucket=bucket, Key=over_key)["ContentLength"]
    assert stored == SYNC_LIMIT_BYTES + 1, f"over-limit object stored as {stored} bytes"

    accepted = textract.analyze_document(
        Document={"S3Object": {"Bucket": bucket, "Name": at_limit_key}}, FeatureTypes=["TABLES"]
    )
    pages = accepted["DocumentMetadata"]["Pages"]
    assert pages == 1, f"the at-limit PNG reported {pages!r} pages, expected 1"
    kinds = [b["BlockType"] for b in accepted["Blocks"]]
    assert kinds.count("PAGE") == 1, f"the at-limit PNG returned block types {kinds!r}"

    refused = _refusal(
        lambda: textract.analyze_document(
            Document={"S3Object": {"Bucket": bucket, "Name": over_key}}, FeatureTypes=["TABLES"]
        )
    )
    expected = (
        "DocumentTooLargeException",
        f"S3 object size {SYNC_LIMIT_BYTES + 1} is more than the maximum limit {SYNC_LIMIT_BYTES}",
    )
    assert refused == expected, f"one byte over the limit answered {refused!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
