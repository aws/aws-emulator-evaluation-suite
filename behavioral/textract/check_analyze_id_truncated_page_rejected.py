"""analyze-id-truncated-page-rejected."""
from __future__ import annotations

import io

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "analyze-id-truncated-page-rejected"
GROUP = "document-format"
SERVICES = ["textract"]

_UNREADABLE = ("UnsupportedDocumentException", "Request has unsupported document format")


def _license_page() -> bytes:
    """A grayscale PNG of a few printed lines, encoded by Pillow."""
    from PIL import Image, ImageDraw

    small = Image.new("L", (240, 120), 255)
    pen = ImageDraw.Draw(small)
    for row, text in enumerate(("DRIVER LICENSE", "DL 40021877", "JANE Q SAMPLE")):
        pen.text((12, 12 + row * 32), text, fill=0)
    big = small.resize((960, 480), Image.LANCZOS)
    out = io.BytesIO()
    big.save(out, format="PNG")
    return out.getvalue()


def _decodes(blob: bytes) -> bool:
    """Whether Pillow can decode every pixel of ``blob``."""
    from PIL import Image

    try:
        with Image.open(io.BytesIO(blob)) as img:
            img.load()
    except OSError:
        return False
    return True


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """AnalyzeID analyzes an intact PNG page, alone or twice, and refuses the same PNG cut off
    mid-stream with UnsupportedDocumentException, alone or as the second page beside an intact one.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/API_AnalyzeID.html
    """
    textract = ctx.client("textract")
    intact = _license_page()
    cut = intact[: len(intact) // 2]
    assert _decodes(intact), "the intact page does not decode locally"
    assert not _decodes(cut), f"the {len(cut)}-byte prefix still decodes, so it is not truncated"

    one = textract.analyze_id(DocumentPages=[{"Bytes": intact}])
    assert one["DocumentMetadata"] == {"Pages": 1}, f"one page gave {one['DocumentMetadata']!r}"
    one_idx = [d["DocumentIndex"] for d in one["IdentityDocuments"]]
    assert one_idx == [1], f"one intact page gave document indexes {one_idx!r}, expected [1]"

    two = textract.analyze_id(DocumentPages=[{"Bytes": intact}, {"Bytes": intact}])
    assert two["DocumentMetadata"] == {"Pages": 2}, f"two pages gave {two['DocumentMetadata']!r}"
    two_idx = sorted(d["DocumentIndex"] for d in two["IdentityDocuments"])
    assert two_idx == [1, 2], f"two intact pages gave document indexes {two_idx!r}, expected [1, 2]"

    alone = _refusal(lambda: textract.analyze_id(DocumentPages=[{"Bytes": cut}]))
    assert alone == _UNREADABLE, f"a truncated page alone answered {alone!r}, expected {_UNREADABLE!r}"

    paired = _refusal(
        lambda: textract.analyze_id(DocumentPages=[{"Bytes": intact}, {"Bytes": cut}])
    )
    assert paired == _UNREADABLE, (
        f"an intact page followed by a truncated one answered {paired!r}, expected {_UNREADABLE!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
