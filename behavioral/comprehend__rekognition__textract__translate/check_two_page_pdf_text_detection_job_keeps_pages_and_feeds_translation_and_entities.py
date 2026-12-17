"""two-page-pdf-text-detection-job-keeps-pages-and-feeds-translation-and-entities."""

from __future__ import annotations

import io
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "two-page-pdf-text-detection-job-keeps-pages-and-feeds-translation-and-entities"
GROUP = "document-chain"
SERVICES = ["comprehend", "rekognition", "s3", "textract", "translate"]

# Page 1 is set large, page 2 small; each line names the entity Comprehend must place on it.
_PAGES = [
    (
        52,
        [
            ("plain", "the bakery sells fresh bread"),
            ("date", "the order ships on the tenth of april"),
            ("amount", "the fee is twenty dollars"),
        ],
    ),
    (
        34,
        [
            ("email", "contact billing@example.net for help"),
            ("plain", "the bridge crosses the wide river"),
        ],
    ),
]

_ENTITY_FOR = {"date": "DATE", "amount": "QUANTITY", "email": "EMAIL"}

# English thresholds on recovered text after _norm: share of a rendered line's distinct tokens
# found in the line read at its position, of a page's tokens found by Rekognition, and of the
# date, amount and email lines carrying their entity type.
_TOKEN_RECALL = 0.8
_ENTITY_RECALL = 0.6


def _norm(text: str) -> list[str]:
    """Lower case, every run of non-alphanumerics a separator."""
    return [t for t in re.split(r"[^a-z0-9]+", text.lower()) if t]


def _recall(want: list[str], got: list[str]) -> float:
    """Share of the distinct tokens in ``want`` that appear in ``got``."""
    return len(set(want) & set(got)) / len(set(want))


def _page_image(size: int, lines: list[str]):
    from PIL import Image, ImageDraw, ImageFont

    font = ImageFont.load_default(size=size)
    page = Image.new("L", (1700, 2200), 255)
    draw = ImageDraw.Draw(page)
    y = 200
    for text in lines:
        draw.text((150, y), text, fill=0, font=font)
        y += size * 3
    return page


def _text_crop(img):
    """The page cut to its printed text plus a white margin, so the text fills the image Rekognition reads."""
    from PIL import ImageOps

    left, top, right, bottom = ImageOps.invert(img).getbbox()
    return img.crop(
        (
            max(0, left - 40),
            max(0, top - 40),
            min(img.width, right + 40),
            min(img.height, bottom + 40),
        )
    )


def _png(img) -> bytes:
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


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


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _job_result(ctx, textract, job_id: str, cap_s: float) -> list[dict]:
    """Poll the text detection job to a terminal status and return every result page."""
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    while True:
        first = textract.get_document_text_detection(JobId=job_id)
        if first["JobStatus"] in ("SUCCEEDED", "FAILED", "PARTIAL_SUCCESS"):
            break
        if time.monotonic() > deadline:
            message = f"text detection job still {first['JobStatus']!r} when its wait ran out"
            if _budget_spent(ctx):
                raise TimeoutError(message)
            raise AssertionError(message)
        time.sleep(2)
    assert first["JobStatus"] == "SUCCEEDED", (
        f"text detection job ended {first['JobStatus']!r}: {first.get('StatusMessage')!r}"
    )
    results = [first]
    while results[-1].get("NextToken"):
        results.append(
            textract.get_document_text_detection(JobId=job_id, NextToken=results[-1]["NextToken"])
        )
    return results


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A two-page PDF read by an asynchronous text detection job reports two pages and every line
    on its own page in order, agreeing with Rekognition on each page's text; the recovered English
    yields DATE, QUANTITY and EMAIL entities on their lines and translates into Spanish.
    """
    s3 = ctx.client("s3")
    textract = ctx.client("textract")
    rekognition = ctx.client("rekognition")
    comprehend = ctx.client("comprehend")
    translate = ctx.client("translate")

    bucket = ctx.unique_name("sim2real-xsvc-pdf-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    images = [_page_image(size, [t for _, t in spec]) for size, spec in _PAGES]
    buf = io.BytesIO()
    images[0].save(buf, "PDF", save_all=True, append_images=images[1:], resolution=200.0)
    key = "two-pages.pdf"
    s3.put_object(Bucket=bucket, Key=key, Body=buf.getvalue(), ContentType="application/pdf")
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey", "NoSuchBucket")
    )

    job = textract.start_document_text_detection(
        DocumentLocation={"S3Object": {"Bucket": bucket, "Name": key}}
    )
    results = _job_result(ctx, textract, job["JobId"], 600.0)
    assert results[0]["DocumentMetadata"]["Pages"] == 2, (
        f"DocumentMetadata.Pages {results[0]['DocumentMetadata']['Pages']!r}, expected 2"
    )
    blocks = [b for r in results for b in r["Blocks"]]
    page_blocks = sorted(b["Page"] for b in blocks if b["BlockType"] == "PAGE")
    assert page_blocks == [1, 2], f"PAGE blocks on pages {page_blocks!r}, expected [1, 2]"

    entity_lines, entity_hits = 0, 0
    for number, ((_, spec), img) in enumerate(zip(_PAGES, images, strict=True), start=1):
        label = f"page {number}"
        want = [_norm(t) for _, t in spec]
        lines = [b for b in blocks if b["BlockType"] == "LINE" and b["Page"] == number]
        assert len(lines) == len(want), f"{label}: {len(lines)} LINE blocks, expected {len(want)}"
        for pos, (block, line) in enumerate(zip(lines, want, strict=True)):
            got = _norm(block["Text"])
            score = _recall(line, got)
            assert score >= _TOKEN_RECALL, (
                f"{label}: LINE {pos} {got!r} recovers {score:.2f} of rendered line {line!r}, "
                f"expected >= {_TOKEN_RECALL}"
            )
        tops = [b["Geometry"]["BoundingBox"]["Top"] for b in lines]
        assert tops == sorted(tops) and len(set(tops)) == len(tops), (
            f"{label}: LINE tops {tops!r} do not descend the page in returned order"
        )

        rek = rekognition.detect_text(Image={"Bytes": _png(_text_crop(img))})["TextDetections"]
        rek_tokens = [t for d in rek if d["Type"] == "LINE" for t in _norm(d["DetectedText"])]
        score = _recall([t for line in want for t in line], rek_tokens)
        assert score >= _TOKEN_RECALL, (
            f"{label}: Rekognition DetectText recovers {score:.2f} of rendered tokens, expected >= {_TOKEN_RECALL}"
        )

        recovered = [b["Text"] for b in lines]
        joined = "\n".join(recovered)
        entities = comprehend.detect_entities(Text=joined, LanguageCode="en")["Entities"]
        pii = comprehend.detect_pii_entities(Text=joined, LanguageCode="en")["Entities"]
        for e in pii:
            if e["Type"] == "EMAIL":
                span = joined[e["BeginOffset"] : e["EndOffset"]]
                assert "@" in span, f"{label}: EMAIL PII span {span!r} holds no '@'"
        begin = 0
        for (kind, _), line in zip(spec, recovered, strict=True):
            end = begin + len(line)
            if kind in _ENTITY_FOR:
                pool = pii if kind == "email" else entities
                found = {
                    e["Type"] for e in pool if e["BeginOffset"] >= begin and e["EndOffset"] <= end
                }
                entity_lines += 1
                entity_hits += _ENTITY_FOR[kind] in found
            begin = end + 1

        plain = [line for (kind, _), line in zip(spec, recovered, strict=True) if kind == "plain"]
        tr = translate.translate_text(
            Text=". ".join(plain), SourceLanguageCode="en", TargetLanguageCode="es"
        )
        assert tr["TargetLanguageCode"] == "es", (
            f"{label}: TargetLanguageCode {tr['TargetLanguageCode']!r}"
        )
        assert _norm(tr["TranslatedText"]) != _norm(". ".join(plain)), (
            f"{label}: translation {tr['TranslatedText']!r} is the English source unchanged"
        )
        langs = comprehend.detect_dominant_language(Text=tr["TranslatedText"])["Languages"]
        top = max(langs, key=lambda lang: lang["Score"])["LanguageCode"]
        assert top == "es", (
            f"{label}: translation's dominant language {top!r}, expected 'es': {langs!r}"
        )

    share = entity_hits / entity_lines
    assert share >= _ENTITY_RECALL, (
        f"{entity_hits} of {entity_lines} date, amount and email lines carry their entity type, "
        f"expected a share >= {_ENTITY_RECALL}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
