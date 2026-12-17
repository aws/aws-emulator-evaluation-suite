"""analyze-document-s3-key-case-mismatch-rejected."""
from __future__ import annotations

import struct
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "analyze-document-s3-key-case-mismatch-rejected"
GROUP = "document-source"
SERVICES = ["textract", "s3"]

_UNREADABLE = (
    "InvalidS3ObjectException",
    "Unable to get object metadata from S3. Check object key, region and/or access permissions.",
)


def _blank_form() -> bytes:
    """A plain 64x48 light-grey grayscale PNG."""

    def chunk(kind: bytes, body: bytes) -> bytes:
        return (struct.pack(">I", len(body)) + kind + body
                + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF))

    rows = (b"\x00" + b"\xee" * 64) * 48
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", 64, 48, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows))
            + chunk(b"IEND", b""))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an accepted call raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was analyzed: {answer.get('DocumentMetadata')!r}")


def _one_page(answer: dict, what: str) -> None:
    pages = [b for b in answer["Blocks"] if b["BlockType"] == "PAGE"]
    assert answer["DocumentMetadata"] == {"Pages": 1}, (
        f"{what}: metadata {answer['DocumentMetadata']!r}"
    )
    assert len(pages) == 1, f"{what}: {len(pages)} PAGE block(s)"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """AnalyzeDocument matches the S3 object name case-sensitively: a name differing from the stored
    key only in letter case is refused with InvalidS3ObjectException until that exact key exists.
    """
    s3 = ctx.client("s3")
    textract = ctx.client("textract")
    bucket = ctx.unique_name("sim2real-txcase-").lower()
    stored, asked = "intake/Claim-Form.png", "intake/claim-form.png"

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=stored, Body=_blank_form())
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=stored), "NoSuchBucket"))

    def analyze(name: str) -> dict:
        return textract.analyze_document(
            Document={"S3Object": {"Bucket": bucket, "Name": name}}, FeatureTypes=["TABLES"]
        )

    _one_page(analyze(stored), "the stored key")

    got = _refused(lambda: analyze(asked))
    assert got == _UNREADABLE, f"the lower-cased name answered {got!r}, expected {_UNREADABLE!r}"

    listed = s3.list_objects_v2(Bucket=bucket, Prefix="intake/")
    keys = sorted(o["Key"] for o in listed.get("Contents", []))
    assert keys == [stored], f"the bucket holds {keys!r} after the refused request"

    s3.put_object(Bucket=bucket, Key=asked, Body=_blank_form())
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=asked), "NoSuchBucket"))
    _one_page(analyze(asked), "the lower-cased name once uploaded")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
