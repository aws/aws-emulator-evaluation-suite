"""get-document-analysis-text-detection-job-id-rejected."""

from __future__ import annotations

import io
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-document-analysis-text-detection-job-id-rejected"
GROUP = "async-job-lifecycle"
SERVICES = ["textract", "s3"]

MARKER = "KESTREL"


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _note_png() -> bytes:
    """One printed line holding the marker word."""
    from PIL import Image, ImageDraw, ImageFont

    page = Image.new("L", (1200, 400), 255)
    ImageDraw.Draw(page).text(
        (100, 160), f"FIELD NOTE {MARKER}", fill=0, font=ImageFont.load_default(size=56)
    )
    out = io.BytesIO()
    page.save(out, format="PNG")
    return out.getvalue()


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 60 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 60.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 61.0


def _wait_done(ctx, get, job_id: str, what: str) -> dict:
    """``get(JobId=job_id)`` once the job leaves IN_PROGRESS."""
    budget_s = _budget_s(ctx, 300.0)
    deadline = time.monotonic() + budget_s
    while True:
        got = get(JobId=job_id)
        if got["JobStatus"] != "IN_PROGRESS":
            return got
        if time.monotonic() > deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended while the {what} job was IN_PROGRESS")
            raise AssertionError(f"{what} job still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(2)


def _jobs_ended(ctx, textract, jobs: list[tuple[str, str]]):
    """A cleanup that waits for every started job to leave IN_PROGRESS before the object goes."""

    def wait_all() -> None:
        for kind, job_id in jobs:
            get = (
                textract.get_document_text_detection
                if kind == "text detection"
                else textract.get_document_analysis
            )
            _wait_done(ctx, get, job_id, kind)

    return wait_all


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A JobId from StartDocumentTextDetection is not a document analysis job: GetDocumentAnalysis
    refuses it with InvalidJobIdException while serving an analysis job on the same object, and the
    text detection results stay readable.
    """
    s3 = ctx.client("s3")
    textract = ctx.client("textract")
    bucket = ctx.unique_name("sim2real-txjob-")
    extra = {}
    # us-east-1 takes no LocationConstraint; every other Region requires its own.
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    key = "note.png"
    s3.put_object(Bucket=bucket, Key=key, Body=_note_png(), ContentType="image/png")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))
    jobs: list[tuple[str, str]] = []
    # Registered after the object's delete, so it runs first: no job loses its input mid-read.
    ctx.on_cleanup(_jobs_ended(ctx, textract, jobs), holds_earlier=True)

    where = {"S3Object": {"Bucket": bucket, "Name": key}}
    job_id = textract.start_document_text_detection(DocumentLocation=where)["JobId"]
    jobs.append(("text detection", job_id))
    analysis_id = textract.start_document_analysis(DocumentLocation=where, FeatureTypes=["FORMS"])[
        "JobId"
    ]
    jobs.append(("document analysis", analysis_id))

    # Positive control: GetDocumentAnalysis serves an analysis job on the same object.
    analysed = _wait_done(ctx, textract.get_document_analysis, analysis_id, "document analysis")
    assert analysed["JobStatus"] == "SUCCEEDED", (
        f"analysis job ended {analysed['JobStatus']!r}, not SUCCEEDED"
    )
    analysed_words = {b["Text"].upper() for b in analysed["Blocks"] if b["BlockType"] == "WORD"}
    assert MARKER in analysed_words, (
        f"document analysis read words {sorted(analysed_words)!r}, missing {MARKER!r}"
    )

    done = _wait_done(ctx, textract.get_document_text_detection, job_id, "text detection")
    assert done["JobStatus"] == "SUCCEEDED", f"job ended {done['JobStatus']!r}, not SUCCEEDED"
    words = {b["Text"].upper() for b in done["Blocks"] if b["BlockType"] == "WORD"}
    assert MARKER in words, f"text detection read words {sorted(words)!r}, missing {MARKER!r}"

    got = _refusal(lambda: textract.get_document_analysis(JobId=job_id))
    assert got == ("InvalidJobIdException", "Request has invalid Job Id"), (
        f"GetDocumentAnalysis with a text detection JobId gave {got!r}"
    )

    again = textract.get_document_text_detection(JobId=job_id)
    assert again["JobStatus"] == "SUCCEEDED", (
        f"after the refused read the job reports {again['JobStatus']!r}, not SUCCEEDED"
    )
    again_words = {b["Text"].upper() for b in again["Blocks"] if b["BlockType"] == "WORD"}
    assert again_words == words, (
        f"text detection words changed after the refused read: {sorted(again_words)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
