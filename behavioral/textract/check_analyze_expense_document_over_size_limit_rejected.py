"""analyze-expense-document-over-size-limit-rejected."""
from __future__ import annotations

import struct
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "analyze-expense-document-over-size-limit-rejected"
GROUP = "document-limits"
SERVICES = ["textract"]

# Synchronous operations accept a document of at most 10 MB in memory.
_LIMIT_BYTES = 10 * 1024 * 1024


def _chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def _receipt_png(total_size: int) -> bytes:
    """A white 200x120 grayscale PNG padded to exactly ``total_size`` bytes.

    The padding is a private ancillary chunk, which PNG decoders skip, so the image stays readable.
    """
    width, height = 200, 120
    rows = b"".join(b"\x00" + b"\xff" * width for _ in range(height))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    head = b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr)
    body = _chunk(b"IDAT", zlib.compress(rows, 9))
    tail = _chunk(b"IEND", b"")
    pad = total_size - len(head) - len(body) - len(tail) - 12
    assert pad > 0, f"cannot pad a PNG down to {total_size} bytes"
    png = head + _chunk(b"paDd", b"\x00" * pad) + body + tail
    assert len(png) == total_size, f"built {len(png)} bytes, wanted {total_size}"
    return png


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """AnalyzeExpense reads an S3 document of exactly 10 MB and refuses one a byte larger with
    DocumentTooLargeException, so the synchronous size limit sits at the documented boundary.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/limits-document.html
    """
    s3 = ctx.client("s3")
    textract = ctx.client("textract")
    bucket = ctx.unique_name("sim2real-behav-txexp-")

    create = {"Bucket": bucket}
    # us-east-1 is the one Region where S3 refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    at_limit, over_limit = "receipts/at-limit.png", "receipts/over-limit.png"
    s3.put_object(Bucket=bucket, Key=at_limit, Body=_receipt_png(_LIMIT_BYTES))
    ctx.on_cleanup(
        _teardown(lambda b=bucket, k=at_limit: s3.delete_object(Bucket=b, Key=k), "NoSuchKey")
    )
    s3.put_object(Bucket=bucket, Key=over_limit, Body=_receipt_png(_LIMIT_BYTES + 1))
    ctx.on_cleanup(
        _teardown(lambda b=bucket, k=over_limit: s3.delete_object(Bucket=b, Key=k), "NoSuchKey")
    )

    sizes = {
        k: s3.head_object(Bucket=bucket, Key=k)["ContentLength"] for k in (at_limit, over_limit)
    }
    want_sizes = {at_limit: _LIMIT_BYTES, over_limit: _LIMIT_BYTES + 1}
    assert sizes == want_sizes, f"stored sizes {sizes!r}, expected {want_sizes!r}"

    # Legal neighbour: the document at the limit is analyzed as a one-page expense document.
    ok = textract.analyze_expense(Document={"S3Object": {"Bucket": bucket, "Name": at_limit}})
    assert ok["DocumentMetadata"]["Pages"] == 1, f"at-limit metadata {ok['DocumentMetadata']!r}"
    docs = ok["ExpenseDocuments"]
    assert len(docs) == 1, f"expected one expense document at the limit, got {len(docs)}"
    pages = [b for b in docs[0]["Blocks"] if b["BlockType"] == "PAGE"]
    kinds = [b["BlockType"] for b in docs[0]["Blocks"]]
    assert len(pages) == 1, f"expected one PAGE block, got block types {kinds!r}"

    oversized = {"S3Object": {"Bucket": bucket, "Name": over_limit}}
    got = _refusal(lambda: textract.analyze_expense(Document=oversized))
    expected = (
        "DocumentTooLargeException",
        f"S3 object size {_LIMIT_BYTES + 1} is more than the maximum limit {_LIMIT_BYTES}",
    )
    assert got == expected, f"one byte over the limit answered {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
