"""analyze-document-truncated-png-rejected."""
from __future__ import annotations

import io

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "analyze-document-truncated-png-rejected"
GROUP = "document-format"
SERVICES = ["textract"]

_WORDS = ("QUARTERLY", "LEDGER")


def _ledger_png() -> bytes:
    """An RGB PNG with each word of ``_WORDS`` printed large on a line of its own."""
    from PIL import Image, ImageDraw, ImageFont

    face = ImageFont.load_default(size=72)
    page = Image.new("RGB", (900, 400), "white")
    pen = ImageDraw.Draw(page)
    for line, word in enumerate(_WORDS):
        pen.text((60, 60 + line * 150), word, fill="black", font=face)
    buf = io.BytesIO()
    page.save(buf, format="PNG")
    return buf.getvalue()


def _fully_decodable(blob: bytes) -> bool:
    from PIL import Image

    try:
        with Image.open(io.BytesIO(blob)) as img:
            img.load()
    except OSError:
        return False
    return True


def _refused_with(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; an accepted call fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a response with keys {sorted(reply)!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """AnalyzeDocument reads the printed words of an intact PNG, and refuses the first 60 percent
    of the same file with UnsupportedDocumentException rather than analyzing a partial image.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/API_AnalyzeDocument.html
    """
    textract = ctx.client("textract")
    whole = _ledger_png()
    partial = whole[: len(whole) * 6 // 10]
    assert _fully_decodable(whole), "the intact PNG does not decode locally"
    assert not _fully_decodable(partial), "the cut PNG still decodes, so nothing was removed"

    read = textract.analyze_document(Document={"Bytes": whole}, FeatureTypes=["FORMS"])
    assert read["DocumentMetadata"] == {"Pages": 1}, f"metadata {read['DocumentMetadata']!r}"
    words = {b["Text"].upper() for b in read["Blocks"] if b["BlockType"] == "WORD"}
    assert set(_WORDS) <= words, f"WORD blocks {sorted(words)!r} miss some of {list(_WORDS)!r}"

    got = _refused_with(
        lambda: textract.analyze_document(Document={"Bytes": partial}, FeatureTypes=["FORMS"])
    )
    want = ("UnsupportedDocumentException", "Request has unsupported document format")
    assert got == want, f"the truncated PNG answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
