"""analyze-expense-s3-delete-marker-rejected."""
from __future__ import annotations

import re
import struct
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "analyze-expense-s3-delete-marker-rejected"
GROUP = "document-source"
SERVICES = ["textract", "s3"]

# A versioned write or delete answers an opaque version id of URL-safe characters.
_VERSION_ID = re.compile(r"[A-Za-z0-9._-]{16,}")

_UNREADABLE = (
    "InvalidS3ObjectException",
    "Unable to get object metadata from S3. Check object key, region and/or access permissions.",
)


def _slip() -> bytes:
    """A plain 36x72 near-white grayscale PNG shaped like a till slip."""

    def chunk(kind: bytes, body: bytes) -> bytes:
        return (struct.pack(">I", len(body)) + kind + body
                + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF))

    rows = (b"\x00" + b"\xfa" * 36) * 72
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", 36, 72, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows))
            + chunk(b"IEND", b""))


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
    raise AssertionError(f"the request was analyzed: {answer.get('DocumentMetadata')!r}")


def _analyzed(answer: dict, what: str) -> None:
    assert answer["DocumentMetadata"] == {"Pages": 1}, (
        f"{what}: metadata {answer['DocumentMetadata']!r}"
    )
    assert len(answer["ExpenseDocuments"]) == 1, (
        f"{what}: {len(answer['ExpenseDocuments'])} expense document(s)"
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """AnalyzeExpense refuses an S3 key whose current version is a delete marker with
    InvalidS3ObjectException, still reads the hidden version named by Version, and reads the key
    again once the marker is removed.
    """
    s3 = ctx.client("s3")
    textract = ctx.client("textract")
    bucket = ctx.unique_name("sim2real-txmark-").lower()
    key = "expenses/slip.png"

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_versioned_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    version = s3.put_object(Bucket=bucket, Key=key, Body=_slip())["VersionId"]
    assert _VERSION_ID.fullmatch(version), f"a versioned write returned version {version!r}"

    def analyze(**extra) -> dict:
        return textract.analyze_expense(
            Document={"S3Object": {"Bucket": bucket, "Name": key, **extra}}
        )

    _analyzed(analyze(), "the live key")

    removed = s3.delete_object(Bucket=bucket, Key=key)
    assert removed.get("DeleteMarker") is True, f"an unversioned delete answered {removed!r}"
    marker = removed["VersionId"]
    assert _VERSION_ID.fullmatch(marker), f"the delete marker has version {marker!r}"
    assert marker != version, "the delete marker reused the object's version id"

    got = _refused(lambda: analyze())
    assert got == _UNREADABLE, f"the key behind a delete marker answered {got!r}"

    _analyzed(analyze(Version=version), "the hidden version named explicitly")

    s3.delete_object(Bucket=bucket, Key=key, VersionId=marker)
    listed = s3.list_object_versions(Bucket=bucket, Prefix=key)
    assert not listed.get("DeleteMarkers"), (
        f"{len(listed['DeleteMarkers'])} delete marker(s) remain after removing the marker"
    )
    _analyzed(analyze(), "the key once its delete marker is removed")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
