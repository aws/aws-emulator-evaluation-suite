"""get-document-text-detection-pages-three-page-pdf-by-max-results."""

from __future__ import annotations

import io
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-document-text-detection-pages-three-page-pdf-by-max-results"
GROUP = "async-job-lifecycle"
SERVICES = ["textract", "s3"]

# Each page carries one marker word that appears on no other page.
PAGE_MARKERS = ("ZEBRA", "QUARTZ", "WALRUS")
FILLER = (
    ("OPEN", "WIDE", "GREEN", "FIELD"),
    ("CALM", "BLUE", "LAKE", "SHORE"),
    ("TALL", "OAK", "TREE", "LINE"),
    ("WARM", "DRY", "SAND", "DUNE"),
    ("SOFT", "GREY", "STONE", "WALL"),
    ("COLD", "DEEP", "NORTH", "SEA"),
    ("FAST", "RED", "FOX", "TRAIL"),
    ("DARK", "PINE", "HILL", "ROAD"),
)
PAGE_SIZE = 50


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _three_page_pdf() -> bytes:
    """A PDF of three letter-size pages: a marker line, then eight filler lines of four words."""
    from PIL import Image, ImageDraw, ImageFont

    font = ImageFont.load_default(size=56)
    pages = []
    for marker in PAGE_MARKERS:
        page = Image.new("L", (1700, 2200), 255)
        pen = ImageDraw.Draw(page)
        pen.text((150, 200), f"SECTION {marker}", fill=0, font=font)
        for n, words in enumerate(FILLER):
            pen.text((150, 420 + n * 190), "  ".join(words), fill=0, font=font)
        pages.append(page)
    out = io.BytesIO()
    pages[0].save(out, format="PDF", save_all=True, append_images=pages[1:], resolution=200.0)
    return out.getvalue()


def _bucket(ctx, s3) -> str:
    """A tagged bucket of the check's own, emptied and deleted at the end."""
    name = ctx.unique_name("sim2real-txpg-")
    extra = {}
    # us-east-1 takes no LocationConstraint; every other Region requires its own.
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **extra)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 60 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 60.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 61.0


def _wait_succeeded(ctx, textract, job_id: str) -> dict:
    """The first GetDocumentTextDetection page once the job leaves IN_PROGRESS."""
    budget_s = _budget_s(ctx, 600.0)
    deadline = time.monotonic() + budget_s
    while True:
        first = textract.get_document_text_detection(JobId=job_id, MaxResults=PAGE_SIZE)
        if first["JobStatus"] != "IN_PROGRESS":
            return first
        if time.monotonic() > deadline:
            if _budget_spent(ctx):
                raise TimeoutError("run budget ended while the text detection job was IN_PROGRESS")
            raise AssertionError(f"text detection job still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paging a 3-page PDF's text detection with MaxResults=50 until NextToken is absent yields pages
    of at most 50 blocks whose union has unique Ids, Page 1..3, and each page's marker on that page.

    Reference: https://docs.aws.amazon.com/textract/latest/APIReference/API_GetDocumentTextDetection.html
    """
    s3 = ctx.client("s3")
    textract = ctx.client("textract")
    bucket = _bucket(ctx, s3)
    key = "three-pages.pdf"
    s3.put_object(Bucket=bucket, Key=key, Body=_three_page_pdf(), ContentType="application/pdf")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    jobs: list[str] = []
    # Registered after the object's delete, so it runs first: the job never loses its input.
    ctx.on_cleanup(lambda: [_wait_succeeded(ctx, textract, j) for j in jobs], holds_earlier=True)

    job_id = textract.start_document_text_detection(
        DocumentLocation={"S3Object": {"Bucket": bucket, "Name": key}}
    )["JobId"]
    jobs.append(job_id)
    first = _wait_succeeded(ctx, textract, job_id)
    assert first["JobStatus"] == "SUCCEEDED", f"job ended {first['JobStatus']!r}, not SUCCEEDED"
    assert first["DocumentMetadata"]["Pages"] == 3, (
        f"DocumentMetadata.Pages is {first['DocumentMetadata']['Pages']!r}, expected 3"
    )

    responses = [first]
    while "NextToken" in responses[-1]:
        assert len(responses) < 20, f"still paging after {len(responses)} responses"
        responses.append(
            textract.get_document_text_detection(
                JobId=job_id, MaxResults=PAGE_SIZE, NextToken=responses[-1]["NextToken"]
            )
        )
    sizes = [len(r["Blocks"]) for r in responses]
    assert all(n <= PAGE_SIZE for n in sizes), f"response sizes {sizes!r} exceed MaxResults=50"

    blocks = [b for r in responses for b in r["Blocks"]]
    # 27 rendered lines yield at least 3 PAGE + 27 LINE + 27 WORD blocks however OCR splits them.
    assert len(blocks) > PAGE_SIZE, (
        f"union holds {len(blocks)} blocks over {sizes!r}, expected > 50"
    )
    assert len(responses) >= 2, f"{len(blocks)} blocks came in one response of MaxResults=50"
    ids = [b["Id"] for b in blocks]
    assert len(set(ids)) == len(ids), f"{len(ids) - len(set(ids))} duplicate block Ids across pages"

    page_numbers = {b["Page"] for b in blocks}
    assert page_numbers == {1, 2, 3}, f"block Page values {sorted(page_numbers)!r}, expected 1..3"
    page_blocks = sorted(b["Page"] for b in blocks if b["BlockType"] == "PAGE")
    assert page_blocks == [1, 2, 3], f"PAGE blocks on pages {page_blocks!r}, expected [1, 2, 3]"

    for n, marker in enumerate(PAGE_MARKERS, start=1):
        where = sorted(
            {
                b["Page"]
                for b in blocks
                if b["BlockType"] in ("WORD", "LINE") and marker in b["Text"].upper()
            }
        )
        assert where == [n], f"marker {marker!r} rendered on page {n} was read on pages {where!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
