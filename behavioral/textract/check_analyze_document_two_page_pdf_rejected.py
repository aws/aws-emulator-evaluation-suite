"""analyze-document-two-page-pdf-rejected."""
from __future__ import annotations

import importlib.util
import io
import re
import time

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "analyze-document-two-page-pdf-rejected"
GROUP = "document-format"
SERVICES = ["textract"]

_JOB_ID = re.compile(r"[a-zA-Z0-9_-]{1,64}")


def _sheet(caption: str) -> Image.Image:
    """A letter-size page at 150 dpi with ``caption`` near its top."""
    from PIL import Image, ImageDraw
    label = Image.new("L", (14 + 7 * len(caption), 22), 255)
    ImageDraw.Draw(label).text((7, 5), caption, fill=0)
    label = label.resize((label.width * 6, label.height * 6), Image.NEAREST)
    page = Image.new("L", (1275, 1650), 255)
    page.paste(label, (150, 150))
    return page.convert("RGB")


def _pdf(pages: list[Image.Image]) -> bytes:
    from PIL import Image, ImageDraw
    buf = io.BytesIO()
    pages[0].save(buf, format="PDF", save_all=True, append_images=pages[1:], resolution=150.0)
    return buf.getvalue()


def _refused_with(op):
    """Return (code, message) of the refusal ``op`` raises; raise if it is accepted."""
    try:
        out = op()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"accepted where a refusal was expected: {out!r}")


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _finished_analysis(tx, job_id: str, budget_s: float) -> list[dict]:
    """Every page of a document analysis job once it leaves IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        first = tx.get_document_analysis(JobId=job_id)
        if first["JobStatus"] != "IN_PROGRESS":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"analysis job still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(2)
    pages = [first]
    while pages[-1].get("NextToken"):
        pages.append(tx.get_document_analysis(JobId=job_id, NextToken=pages[-1]["NextToken"]))
    return pages


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Synchronous AnalyzeDocument refuses a two-page PDF with UnsupportedDocumentException while it
    reads a one-page PDF, and the asynchronous StartDocumentAnalysis reads both pages of the same file.
    """
    missing = [m for m in ("PIL",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    tx = ctx.client("textract")
    s3 = ctx.client("s3")
    front, back = _sheet("SLATE"), _sheet("GRANITE")
    two_pages = _pdf([front, back])

    single = tx.analyze_document(Document={"Bytes": _pdf([front])}, FeatureTypes=["TABLES"])
    assert single["DocumentMetadata"]["Pages"] == 1, f"one-page PDF {single['DocumentMetadata']!r}"
    words = {b["Text"] for b in single["Blocks"] if b["BlockType"] == "WORD"}
    assert "SLATE" in words, f"one-page PDF read as words {words!r}"

    got = _refused_with(
        lambda: tx.analyze_document(Document={"Bytes": two_pages}, FeatureTypes=["TABLES"])
    )
    assert got == ("UnsupportedDocumentException", "Request has unsupported document format"), (
        f"a two-page PDF answered {got!r}"
    )

    bucket = ctx.unique_name("sim2real-ad-pdf-")
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    create_bucket = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_bucket["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_bucket)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="two-page.pdf", Body=two_pages, ContentType="application/pdf")

    job = tx.start_document_analysis(
        DocumentLocation={"S3Object": {"Bucket": bucket, "Name": "two-page.pdf"}},
        FeatureTypes=["TABLES"],
    )
    assert _JOB_ID.fullmatch(job["JobId"]), (
        f"StartDocumentAnalysis returned a JobId of {len(job['JobId'])} chars outside [a-zA-Z0-9_-]{{1,64}}"
    )
    budget = max(30.0, min(240.0, (ctx.time_left() or 240.0) - 30.0))
    results = _finished_analysis(tx, job["JobId"], budget)
    assert results[0]["JobStatus"] == "SUCCEEDED", f"job ended {results[0]['JobStatus']!r}"
    assert results[0]["DocumentMetadata"]["Pages"] == 2, (
        f"the asynchronous job saw {results[0]['DocumentMetadata']!r}, expected 2 pages"
    )
    by_page: dict[int, set[str]] = {}
    for part in results:
        for blk in part["Blocks"]:
            if blk["BlockType"] == "WORD":
                by_page.setdefault(blk["Page"], set()).add(blk["Text"])
    assert "SLATE" in by_page.get(1, set()) and "GRANITE" in by_page.get(2, set()), (
        f"words by page {by_page!r}, expected SLATE on page 1 and GRANITE on page 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
