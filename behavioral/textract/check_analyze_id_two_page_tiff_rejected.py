"""analyze-id-two-page-tiff-rejected."""
from __future__ import annotations

import io

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "analyze-id-two-page-tiff-rejected"
GROUP = "document-limits"
SERVICES = ["textract"]


def _card_face(label: str):
    from PIL import Image, ImageDraw

    face = Image.new("L", (200, 100), 255)
    ImageDraw.Draw(face).text((14, 40), label, fill=0)
    return face.resize((800, 400), Image.LANCZOS)


def _tiff(page_count: int) -> bytes:
    """An uncompressed grayscale TIFF holding ``page_count`` card faces."""
    faces = [_card_face(f"SIDE {n + 1}") for n in range(page_count)]
    buf = io.BytesIO()
    faces[0].save(buf, format="TIFF", save_all=True, append_images=faces[1:])
    return buf.getvalue()


def _frames(blob: bytes) -> int:
    from PIL import Image

    with Image.open(io.BytesIO(blob)) as img:
        return img.n_frames


def _error_of(fn) -> tuple[str, str]:
    """``(code, message)`` raised by ``fn``; returning normally is itself a failure."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted: {reply.get('DocumentMetadata')!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """AnalyzeID analyzes a one-page TIFF page and refuses a TIFF of two pages with
    UnsupportedDocumentException, alone or after a legal page: a synchronous TIFF has one page.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/limits-document.html
    """
    textract = ctx.client("textract")
    single, double = _tiff(1), _tiff(2)
    counts = (_frames(single), _frames(double))
    assert counts == (1, 2), f"built TIFFs hold {counts!r} pages, expected (1, 2)"

    ok = textract.analyze_id(DocumentPages=[{"Bytes": single}])
    assert ok["DocumentMetadata"] == {"Pages": 1}, f"metadata {ok['DocumentMetadata']!r}"
    indexes = [d["DocumentIndex"] for d in ok["IdentityDocuments"]]
    assert indexes == [1], f"a one-page TIFF gave document indexes {indexes!r}, expected [1]"

    expected = ("UnsupportedDocumentException", "Request has unsupported document format")
    alone = _error_of(lambda: textract.analyze_id(DocumentPages=[{"Bytes": double}]))
    assert alone == expected, f"a two-page TIFF answered {alone!r}, expected {expected!r}"

    after = _error_of(
        lambda: textract.analyze_id(DocumentPages=[{"Bytes": single}, {"Bytes": double}])
    )
    assert after == expected, (
        f"a two-page TIFF after a legal page answered {after!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
