"""rekognition-detect-text-rejects-pdf-page-that-textract-reads."""

from __future__ import annotations

import io
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rekognition-detect-text-rejects-pdf-page-that-textract-reads"
GROUP = "document-chain"
SERVICES = ["comprehend", "rekognition", "textract", "translate"]

_LINES = [
    "the harbor lights glow at night",
    "the parcel arrives on the sixth of august",
]

# Share of the page's distinct tokens, after _norm, that Textract must recover from the PDF and
# Rekognition from the PNG.
_TOKEN_RECALL = 0.8
# The token the date line is found by, which Rekognition must recover in any case.
_DATE_TOKEN = "august"


def _norm(text: str) -> list[str]:
    """Lower case, every run of non-alphanumerics a separator."""
    return [t for t in re.split(r"[^a-z0-9]+", text.lower()) if t]


def _page():
    from PIL import Image, ImageDraw, ImageFont

    font = ImageFont.load_default(size=48)
    img = Image.new("L", (1400, 600), 255)
    draw = ImageDraw.Draw(img)
    for i, text in enumerate(_LINES):
        draw.text((100, 150 + i * 160), text, fill=0, font=font)
    return img


def _encode(img, fmt: str) -> bytes:
    buf = io.BytesIO()
    img.save(buf, fmt)
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Rekognition DetectText refuses a PDF page Textract reads, and the PNG of that same page
    goes through Rekognition, Translate and Comprehend: only the format was refused, not the text.
    """
    textract = ctx.client("textract")
    rekognition = ctx.client("rekognition")
    translate = ctx.client("translate")
    comprehend = ctx.client("comprehend")
    img = _page()
    pdf, png = _encode(img, "PDF"), _encode(img, "PNG")
    want = [_norm(t) for t in _LINES]

    read = textract.detect_document_text(Document={"Bytes": pdf})
    got = [_norm(b["Text"]) for b in read["Blocks"] if b["BlockType"] == "LINE"]
    assert len(got) == len(want), (
        f"Textract read {len(got)} lines from the PDF page, expected {len(want)}"
    )
    wanted = {t for line in want for t in line}
    score = len(wanted & {t for line in got for t in line}) / len(wanted)
    assert score >= _TOKEN_RECALL, (
        f"Textract recovers {score:.2f} of the PDF page's tokens, expected >= {_TOKEN_RECALL}: {got!r}"
    )

    refused = _refusal(lambda: rekognition.detect_text(Image={"Bytes": pdf}))
    assert refused == ("InvalidImageFormatException", "Request has invalid image format"), (
        f"Rekognition DetectText on PDF bytes answered {refused!r}"
    )

    detections = rekognition.detect_text(Image={"Bytes": png})["TextDetections"]
    lines = [d["DetectedText"] for d in detections if d["Type"] == "LINE"]
    tokens = {t for line in lines for t in _norm(line)}
    seen = len(wanted & tokens) / len(wanted)
    assert seen >= _TOKEN_RECALL and _DATE_TOKEN in tokens, (
        f"Rekognition DetectText on the PNG recovers {seen:.2f} of the tokens (expected >= {_TOKEN_RECALL}, "
        f"{_DATE_TOKEN!r} among them), missing {sorted(wanted - tokens)!r}; lines {lines!r}"
    )

    date_line = next((line for line in lines if _DATE_TOKEN in _norm(line)), None)
    assert date_line is not None, (
        f"no single Rekognition LINE holds {_DATE_TOKEN!r}; lines {lines!r}"
    )
    entities = comprehend.detect_entities(Text=date_line, LanguageCode="en")["Entities"]
    types = sorted({e["Type"] for e in entities})
    assert "DATE" in types, f"Comprehend found {types!r} in {date_line!r}, expected a DATE"

    tr = translate.translate_text(
        Text=date_line, SourceLanguageCode="auto", TargetLanguageCode="es"
    )
    assert tr["SourceLanguageCode"] == "en", (
        f"Translate detected {tr['SourceLanguageCode']!r}, expected 'en'"
    )
    langs = comprehend.detect_dominant_language(Text=tr["TranslatedText"])["Languages"]
    top = max(langs, key=lambda lang: lang["Score"])["LanguageCode"]
    assert top == "es", f"translation's dominant language {top!r}, expected 'es': {langs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
