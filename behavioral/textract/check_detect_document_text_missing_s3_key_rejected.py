"""detect-document-text-missing-s3-key-rejected."""
from __future__ import annotations

import importlib.util
import io

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "detect-document-text-missing-s3-key-rejected"
GROUP = "document-source"
SERVICES = ["textract"]

_S3_UNREADABLE = (
    "Unable to get object metadata from S3. Check object key, region and/or access permissions."
)


def _word_png(word: str) -> bytes:
    """Black block capitals on white, large enough for OCR."""
    from PIL import Image, ImageDraw
    canvas = Image.new("L", (16 + 7 * len(word), 24), 255)
    ImageDraw.Draw(canvas).text((8, 6), word, fill=0)
    canvas = canvas.resize((canvas.width * 10, canvas.height * 10), Image.NEAREST)
    buf = io.BytesIO()
    canvas.save(buf, format="PNG")
    return buf.getvalue()


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a response: {answer!r}")


def _words(resp) -> list[str]:
    return [b["Text"] for b in resp["Blocks"] if b["BlockType"] == "WORD"]


def _empty_and_delete(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DetectDocumentText naming an S3 key that does not exist is refused with
    InvalidS3ObjectException, and once that key is written the identical request reads its text.
    """
    missing = [m for m in ("PIL",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    s3 = ctx.client("s3")
    textract = ctx.client("textract")
    bucket = ctx.unique_name("sim2real-ddt-src-")
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    create_bucket = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_bucket["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_bucket)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key="scans/present.png", Body=_word_png("MAPLE"))
    control = textract.detect_document_text(
        Document={"S3Object": {"Bucket": bucket, "Name": "scans/present.png"}}
    )
    assert "MAPLE" in _words(control), f"control object read as words {_words(control)!r}"

    absent = {"S3Object": {"Bucket": bucket, "Name": "scans/later.png"}}
    got = _refusal(lambda: textract.detect_document_text(Document=absent))
    assert got == ("InvalidS3ObjectException", _S3_UNREADABLE), f"missing key answered {got!r}"

    listed = s3.list_objects_v2(Bucket=bucket, Prefix="scans/later")
    assert listed["KeyCount"] == 0, f"the refused key exists after the refusal: {listed!r}"

    s3.put_object(Bucket=bucket, Key="scans/later.png", Body=_word_png("CEDAR"))
    restored = textract.detect_document_text(Document=absent)
    assert restored["DocumentMetadata"]["Pages"] == 1, f"metadata {restored['DocumentMetadata']!r}"
    words = _words(restored)
    assert "CEDAR" in words and "MAPLE" not in words, (
        f"the newly written key read as words {words!r}, expected CEDAR only"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
