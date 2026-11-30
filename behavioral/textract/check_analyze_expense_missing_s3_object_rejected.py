"""analyze-expense-missing-s3-object-rejected."""
from __future__ import annotations

import struct
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "analyze-expense-missing-s3-object-rejected"
GROUP = "sync-data-plane"
SERVICES = ["textract", "s3"]


def _receipt_image() -> bytes:
    """A 40x60 white grayscale PNG standing in for a scanned receipt."""

    def block(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data)) + kind + data
            + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
        )

    pixels = bytes([0] + [250] * 40) * 60
    return (
        b"\x89PNG\r\n\x1a\n"
        + block(b"IHDR", struct.pack(">IIBBBBB", 40, 60, 8, 0, 0, 0, 0))
        + block(b"IDAT", zlib.compress(pixels))
        + block(b"IEND", b"")
    )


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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """AnalyzeExpense refuses a key absent from the caller's own bucket with InvalidS3ObjectException,
    and the identical request is analyzed once that key is uploaded.
    """
    s3 = ctx.client("s3")
    textract = ctx.client("textract")
    bucket = ctx.unique_name("sim2real-txexp-").lower()
    present, absent = "receipts/march.png", "receipts/april.png"

    request = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        request["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**request)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    image = _receipt_image()
    s3.put_object(Bucket=bucket, Key=present, Body=image)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=present), "NoSuchBucket"))

    control = textract.analyze_expense(Document={"S3Object": {"Bucket": bucket, "Name": present}})
    assert control["DocumentMetadata"]["Pages"] == 1, (
        f"the uploaded receipt reported {control['DocumentMetadata']!r}, expected one page"
    )

    missing = {"S3Object": {"Bucket": bucket, "Name": absent}}
    got = _refusal(lambda: textract.analyze_expense(Document=missing))
    assert got == (
        "InvalidS3ObjectException",
        "Unable to get object metadata from S3. Check object key, region and/or access permissions.",
    ), f"a key that does not exist was refused with {got!r}"

    listed = s3.list_objects_v2(Bucket=bucket, Prefix="receipts/")
    keys = sorted(o["Key"] for o in listed.get("Contents", []))
    assert keys == [present], f"the bucket holds {keys!r}; the refused request must create nothing"

    s3.put_object(Bucket=bucket, Key=absent, Body=image)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=absent), "NoSuchBucket"))
    after = textract.analyze_expense(Document=missing)
    assert after["DocumentMetadata"]["Pages"] == 1, (
        f"the same request after the upload reported {after['DocumentMetadata']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
