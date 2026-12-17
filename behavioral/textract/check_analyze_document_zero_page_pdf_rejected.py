"""analyze-document-zero-page-pdf-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "analyze-document-zero-page-pdf-rejected"
GROUP = "document-format"
SERVICES = ["textract"]

_LETTER = b"[0 0 612 792]"


def _pdf(page_boxes: list[bytes]) -> bytes:
    """A minimal PDF 1.4 file with one blank page per entry of ``page_boxes`` and a valid xref."""
    kids = b" ".join(f"{3 + i} 0 R".encode() for i in range(len(page_boxes)))
    bodies = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [" + kids + b"] /Count " + str(len(page_boxes)).encode() + b" >>",
    ]
    bodies += [b"<< /Type /Page /Parent 2 0 R /MediaBox " + box + b" >>" for box in page_boxes]
    doc = b"%PDF-1.4\n"
    offsets = []
    for number, body in enumerate(bodies, start=1):
        offsets.append(len(doc))
        doc += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
    xref_at = len(doc)
    doc += f"xref\n0 {len(bodies) + 1}\n0000000000 65535 f \n".encode()
    doc += b"".join(f"{off:010d} 00000 n \n".encode() for off in offsets)
    doc += f"trailer\n<< /Size {len(bodies) + 1} /Root 1 0 R >>\n".encode()
    doc += f"startxref\n{xref_at}\n%%EOF\n".encode()
    return doc


def _refusal_of(fn) -> tuple[str, str]:
    """``(code, message)`` from ``fn``'s ClientError; a successful call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"the PDF was accepted with metadata {out.get('DocumentMetadata')!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """AnalyzeDocument accepts a well-formed PDF with one blank letter page as a one-page document,
    and refuses the same file with an empty page tree with UnsupportedDocumentException.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/limits-document.html
    """
    textract = ctx.client("textract")
    one_blank = _pdf([_LETTER])
    no_pages = _pdf([])

    ok = textract.analyze_document(Document={"Bytes": one_blank}, FeatureTypes=["LAYOUT"])
    assert ok["DocumentMetadata"] == {"Pages": 1}, f"metadata {ok['DocumentMetadata']!r}"
    page_blocks = [b for b in ok["Blocks"] if b["BlockType"] == "PAGE"]
    assert len(page_blocks) == 1, f"{len(page_blocks)} PAGE blocks for a one-page PDF"
    words = [b["Text"] for b in ok["Blocks"] if b["BlockType"] == "WORD"]
    assert words == [], f"a blank page produced words {words!r}"

    got = _refusal_of(
        lambda: textract.analyze_document(Document={"Bytes": no_pages}, FeatureTypes=["LAYOUT"])
    )
    want = ("UnsupportedDocumentException", "Request has unsupported document format")
    assert got == want, f"a PDF with no pages answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
