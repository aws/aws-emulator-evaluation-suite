"""detect-document-text-named-older-version-over-size-limit-rejected."""
from __future__ import annotations

import re
import struct
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detect-document-text-named-older-version-over-size-limit-rejected"
GROUP = "document-source"
SERVICES = ["textract", "s3"]

# A synchronous operation reads an S3 document of at most 10 MB (10485760 bytes).
_CEILING = 10 * 1024 * 1024
# A versioned write answers an opaque version id of URL-safe characters.
_VERSION_ID = re.compile(r"[A-Za-z0-9._-]{16,}")


def _sized_png(size: int) -> bytes:
    """A blank 30x40 grayscale PNG grown to exactly ``size`` bytes by a tEXt chunk."""

    def chunk(kind: bytes, body: bytes) -> bytes:
        return (struct.pack(">I", len(body)) + kind + body
                + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF))

    rows = (b"\x00" + b"\xf4" * 30) * 40
    start = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 30, 40, 8, 0, 0, 0, 0))
    start += chunk(b"IDAT", zlib.compress(rows))
    end = chunk(b"IEND", b"")
    label = b"Note\x00"
    room = size - len(start) - len(end) - 12 - len(label)
    assert room >= 0, f"a {size}-byte PNG cannot hold its own header"
    data = start + chunk(b"tEXt", label + b"n" * room) + end
    assert len(data) == size, f"sized PNG is {len(data)} bytes, wanted {size}"
    return data


def _empty_versioned_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refused(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an accepted call raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was read: {answer.get('DocumentMetadata')!r}")


def _single_page(answer: dict, what: str) -> None:
    pages = [b for b in answer["Blocks"] if b["BlockType"] == "PAGE"]
    assert answer["DocumentMetadata"] == {"Pages": 1}, (
        f"{what}: metadata {answer['DocumentMetadata']!r}"
    )
    assert len(pages) == 1, f"{what}: {len(pages)} PAGE block(s)"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DetectDocumentText applies the 10485760-byte limit to the S3 version it names: an older
    version one byte over is refused with DocumentTooLargeException while the current one is read.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/limits-document.html
    """
    s3 = ctx.client("s3")
    textract = ctx.client("textract")
    bucket = ctx.unique_name("sim2real-txolder-").lower()
    key = "archive/page.png"

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_versioned_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    over = s3.put_object(Bucket=bucket, Key=key, Body=_sized_png(_CEILING + 1))["VersionId"]
    assert _VERSION_ID.fullmatch(over), f"the over-size write returned version {over!r}"
    at = s3.put_object(Bucket=bucket, Key=key, Body=_sized_png(_CEILING))["VersionId"]
    assert _VERSION_ID.fullmatch(at), f"the at-limit write returned version {at!r}"
    assert over != at, "two versioned writes did not mint two versions"

    def detect(**extra) -> dict:
        return textract.detect_document_text(
            Document={"S3Object": {"Bucket": bucket, "Name": key, **extra}}
        )

    _single_page(detect(), "the current version at the limit")
    _single_page(detect(Version=at), "the limit version named explicitly")

    got = _refused(lambda: detect(Version=over))
    expected = (
        "DocumentTooLargeException",
        f"S3 object size {_CEILING + 1} is more than the maximum limit {_CEILING}",
    )
    assert got == expected, f"the older over-size version answered {got!r}, expected {expected!r}"

    sizes = {
        v["VersionId"]: v["Size"]
        for v in s3.list_object_versions(Bucket=bucket, Prefix=key).get("Versions", [])
    }
    assert sizes == {over: _CEILING + 1, at: _CEILING}, (
        f"the key holds versions of sizes {sorted(sizes.values())!r} after the refusal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
