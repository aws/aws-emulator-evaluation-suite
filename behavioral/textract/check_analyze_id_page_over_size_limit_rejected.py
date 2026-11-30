"""analyze-id-page-over-size-limit-rejected."""
from __future__ import annotations

import struct
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "analyze-id-page-over-size-limit-rejected"
GROUP = "document-limits"
SERVICES = ["textract"]

MAX_SYNC_DOCUMENT = 10_485_760  # 10 MB, the in-memory ceiling for a synchronous document


def _png_part(tag: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)


def _id_page_image(exact_len: int) -> bytes:
    """A light-gray 320x200 PNG grown to ``exact_len`` bytes with a skippable private chunk."""
    w, h = 320, 200
    scanlines = (b"\x00" + b"\xee" * w) * h
    parts = [
        _png_part(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0)),
        _png_part(b"IDAT", zlib.compress(scanlines)),
        _png_part(b"IEND", b""),
    ]
    used = 8 + sum(len(p) for p in parts) + 12
    filler = _png_part(b"fiLl", b"\x20" * (exact_len - used))
    image = b"\x89PNG\r\n\x1a\n" + parts[0] + filler + parts[1] + parts[2]
    assert len(image) == exact_len, f"image is {len(image)} bytes, wanted {exact_len}"
    return image


def _error_of(call) -> tuple[str, str]:
    """The (code, message) pair ``call`` is refused with; raises if ``call`` succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused but succeeded with {answer!r}")


def _undo(fn, *gone_codes: str):
    def _run() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """AnalyzeID analyzes an identity page stored in S3 at exactly 10 MB, and refuses a page one
    byte larger with DocumentTooLargeException, alone or as the second of two pages.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/limits-document.html
    """
    s3 = ctx.client("s3")
    textract = ctx.client("textract")
    bucket = ctx.unique_name("sim2real-behav-txid-")

    kwargs = {"Bucket": bucket}
    # us-east-1 is the one Region where S3 refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_undo(lambda name=bucket: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    fits, too_big = "ids/front-fits.png", "ids/back-too-big.png"
    for key, size in ((fits, MAX_SYNC_DOCUMENT), (too_big, MAX_SYNC_DOCUMENT + 1)):
        s3.put_object(Bucket=bucket, Key=key, Body=_id_page_image(size), ContentType="image/png")
        ctx.on_cleanup(
            _undo(lambda name=bucket, k=key: s3.delete_object(Bucket=name, Key=k), "NoSuchKey")
        )
        stored = s3.head_object(Bucket=bucket, Key=key)["ContentLength"]
        assert stored == size, f"{key} stored as {stored} bytes, wanted {size}"

    def page(key: str) -> dict:
        return {"S3Object": {"Bucket": bucket, "Name": key}}

    # The page at the ceiling is accepted and analyzed as one identity document of one page.
    answer = textract.analyze_id(DocumentPages=[page(fits)])
    meta = answer["DocumentMetadata"]
    assert meta == {"Pages": 1}, f"metadata was {meta!r}, expected one page"
    idents = answer["IdentityDocuments"]
    indexes = [d["DocumentIndex"] for d in idents]
    assert indexes == [1], f"document indexes {indexes!r}, expected [1]"
    field_types = {f["Type"]["Text"] for f in idents[0]["IdentityDocumentFields"]}
    core = {"FIRST_NAME", "LAST_NAME", "DOCUMENT_NUMBER"}
    assert core <= field_types, f"field types {sorted(field_types)!r} lack some of {sorted(core)!r}"

    wanted = (
        "DocumentTooLargeException",
        f"S3 object size {MAX_SYNC_DOCUMENT + 1} is more than the maximum limit "
        f"{MAX_SYNC_DOCUMENT}",
    )
    alone = _error_of(lambda: textract.analyze_id(DocumentPages=[page(too_big)]))
    assert alone == wanted, f"single oversized page answered {alone!r}, expected {wanted!r}"
    second = _error_of(lambda: textract.analyze_id(DocumentPages=[page(fits), page(too_big)]))
    assert second == wanted, f"oversized second page answered {second!r}, expected {wanted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
