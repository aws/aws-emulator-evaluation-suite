"""analyze-document-s3-object-version-over-size-limit-rejected."""
from __future__ import annotations

import struct
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "analyze-document-s3-object-version-over-size-limit-rejected"
GROUP = "sync-data-plane"
SERVICES = ["textract", "s3"]

# A synchronous analysis reads at most 10485760 bytes of an S3 document.
_MAX_BYTES = 10485760


def _section(tag: bytes, payload: bytes) -> bytes:
    checksum = zlib.crc32(tag + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", checksum)


def _blank_png(padding: int = 0) -> bytes:
    """A 48x48 white grayscale PNG, carrying ``padding`` extra bytes in a text chunk."""
    rows = b"".join(b"\x00" + bytes([255]) * 48 for _ in range(48))
    parts = [
        b"\x89PNG\r\n\x1a\n",
        _section(b"IHDR", struct.pack(">IIBBBBB", 48, 48, 8, 0, 0, 0, 0)),
        _section(b"IDAT", zlib.compress(rows, 9)),
    ]
    if padding:
        parts.append(_section(b"tEXt", b"Note\x00" + b"z" * padding))
    parts.append(_section(b"IEND", b""))
    return b"".join(parts)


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


def _page_count(answer: dict) -> int:
    return sum(1 for b in answer["Blocks"] if b["BlockType"] == "PAGE")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """AnalyzeDocument refuses the latest S3 version when it exceeds 10485760 bytes, naming its size,
    while the same key pinned to an earlier small version is still analyzed.
    """
    s3 = ctx.client("s3")
    textract = ctx.client("textract")
    bucket = ctx.unique_name("sim2real-txver-").lower()
    key = "forms/application.png"

    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    def put(body: bytes) -> str:
        version = s3.put_object(Bucket=bucket, Key=key, Body=body)["VersionId"]
        ctx.on_cleanup(_teardown(
            lambda v=version: s3.delete_object(Bucket=bucket, Key=key, VersionId=v),
            "NoSuchBucket", "NoSuchVersion",
        ))
        return version

    small = _blank_png()
    first = put(small)
    oversized = _blank_png(padding=_MAX_BYTES)
    second = put(oversized)
    assert first != second, f"two puts to a versioned key returned one VersionId {first!r}"

    latest = {"S3Object": {"Bucket": bucket, "Name": key}}
    got = _refusal(lambda: textract.analyze_document(Document=latest, FeatureTypes=["TABLES"]))
    assert got == (
        "DocumentTooLargeException",
        f"S3 object size {len(oversized)} is more than the maximum limit {_MAX_BYTES}",
    ), f"the oversized latest version was refused with {got!r}"

    pinned = {"S3Object": {"Bucket": bucket, "Name": key, "Version": first}}
    old = textract.analyze_document(Document=pinned, FeatureTypes=["TABLES"])
    assert _page_count(old) == 1, (
        f"the small earlier version gave {_page_count(old)} PAGE block(s), expected 1"
    )
    assert old["DocumentMetadata"]["Pages"] == 1, (
        f"the small earlier version reported {old['DocumentMetadata']!r}"
    )

    put(small)
    restored = textract.analyze_document(Document=latest, FeatureTypes=["TABLES"])
    assert _page_count(restored) == 1, (
        f"a new small latest version gave {_page_count(restored)} PAGE block(s), expected 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
