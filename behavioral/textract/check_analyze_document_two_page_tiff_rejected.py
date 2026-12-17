"""analyze-document-two-page-tiff-rejected."""
from __future__ import annotations

import io

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "analyze-document-two-page-tiff-rejected"
GROUP = "document-limits"
SERVICES = ["textract"]

_HEADINGS = ("HARBOR", "MANIFEST")


def _sheet(word: str):
    """One grayscale sheet with ``word`` printed large enough to read."""
    from PIL import Image, ImageDraw, ImageFont

    sheet = Image.new("L", (900, 300), 255)
    ImageDraw.Draw(sheet).text((60, 100), word, fill=0, font=ImageFont.load_default(size=80))
    return sheet


def _tiff_of(words: tuple[str, ...]) -> bytes:
    sheets = [_sheet(w) for w in words]
    stream = io.BytesIO()
    sheets[0].save(stream, format="TIFF", save_all=True, append_images=sheets[1:])
    return stream.getvalue()


def _page_count(blob: bytes) -> int:
    from PIL import Image

    with Image.open(io.BytesIO(blob)) as img:
        return img.n_frames


def _rejection(fn) -> tuple[str, str]:
    """``(code, message)`` from the refusal of ``fn``; acceptance raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal but got metadata {result.get('DocumentMetadata')!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """AnalyzeDocument reads the word on a one-page TIFF and refuses a two-page TIFF with
    UnsupportedDocumentException, since a synchronous TIFF is limited to one page.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/limits-document.html
    """
    textract = ctx.client("textract")
    one_page = _tiff_of(_HEADINGS[:1])
    two_pages = _tiff_of(_HEADINGS)
    built = (_page_count(one_page), _page_count(two_pages))
    assert built == (1, 2), f"TIFF page counts were {built!r}, expected (1, 2)"

    read = textract.analyze_document(Document={"Bytes": one_page}, FeatureTypes=["TABLES"])
    assert read["DocumentMetadata"] == {"Pages": 1}, f"metadata {read['DocumentMetadata']!r}"
    words = {b["Text"].upper() for b in read["Blocks"] if b["BlockType"] == "WORD"}
    assert _HEADINGS[0] in words, f"one-page TIFF read as {sorted(words)!r}, lacks {_HEADINGS[0]!r}"

    got = _rejection(
        lambda: textract.analyze_document(Document={"Bytes": two_pages}, FeatureTypes=["TABLES"])
    )
    want = ("UnsupportedDocumentException", "Request has unsupported document format")
    assert got == want, f"a two-page TIFF answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
