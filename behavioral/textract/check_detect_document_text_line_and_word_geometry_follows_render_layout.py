"""detect-document-text-line-and-word-geometry-follows-render-layout."""
from __future__ import annotations

import io

from behavioral_harness import tags

CHECK = "detect-document-text-line-and-word-geometry-follows-render-layout"
GROUP = "sync-data-plane"
SERVICES = ["textract"]

# Top to bottom; each line indented differently so the layout is not a plain column.
LINES = (
    (40, ("NORTH", "HARBOR", "LANTERN")),
    (260, ("COPPER", "MEADOW", "SIGNAL")),
    (120, ("WINTER", "GARDEN", "PILOT")),
    (380, ("MARBLE", "RIVER", "TOWER")),
    (60, ("SILVER", "FOREST", "BRIDGE")),
)


def _page_png() -> bytes:
    """Five printed lines of three words each, 150 px apart, at the indents in ``LINES``."""
    from PIL import Image, ImageDraw, ImageFont

    font = ImageFont.load_default(size=48)
    page = Image.new("L", (1400, 900), 255)
    pen = ImageDraw.Draw(page)
    for n, (indent, words) in enumerate(LINES):
        pen.text((indent, 80 + n * 150), "  ".join(words), fill=0, font=font)
    out = io.BytesIO()
    page.save(out, format="PNG")
    return out.getvalue()


def _norm(text: str) -> str:
    """Upper-cased text with anything but letters dropped, so stray punctuation does not matter."""
    return "".join(ch for ch in text.upper() if ch.isalpha())


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DetectDocumentText geometry follows the render: the LINE holding each rendered line's first
    word has strictly rising Top in render order and Left at that word's Left, ordered by indent,
    and each rendered line's WORD blocks have strictly increasing Left in reading order.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/text-location.html
    """
    textract = ctx.client("textract")
    blocks = textract.detect_document_text(Document={"Bytes": _page_png()})["Blocks"]

    words_by_text = {}
    for b in blocks:
        if b["BlockType"] == "WORD":
            words_by_text.setdefault(_norm(b["Text"]), []).append(b)
    line_of_word = {
        i: b for b in blocks if b["BlockType"] == "LINE"
        for rel in b.get("Relationships", []) if rel["Type"] == "CHILD" for i in rel["Ids"]
    }

    tops, line_lefts = [], []
    for _, words in LINES:
        found = {w: words_by_text.get(w, []) for w in words}
        assert all(len(v) == 1 for v in found.values()), (
            f"rendered words {list(words)!r} were read {({w: len(v) for w, v in found.items()})!r} times"
        )
        lefts = [found[w][0]["Geometry"]["BoundingBox"]["Left"] for w in words]
        assert all(a < b for a, b in zip(lefts, lefts[1:])), (
            f"WORD Left values for {list(words)!r} are {lefts!r}, expected strictly increasing"
        )
        first = found[words[0]][0]
        line = line_of_word.get(first["Id"])
        assert line is not None, f"WORD {words[0]!r} is the CHILD of no LINE block"
        box = line["Geometry"]["BoundingBox"]
        assert abs(box["Left"] - lefts[0]) < 0.01, (
            f"LINE holding {words[0]!r} has Left {box['Left']!r}, not its first WORD Left {lefts[0]!r}"
        )
        tops.append(box["Top"])
        line_lefts.append(box["Left"])

    assert all(0.0 <= t <= 1.0 for t in tops), f"LINE Top values {tops!r} are not page ratios"
    assert all(a < b for a, b in zip(tops, tops[1:])), (
        f"LINE Top values in render order are {tops!r}, expected strictly increasing"
    )
    # The indents differ, so the LINE Left values follow the rendered indent order.
    by_indent = [line_lefts[n] for n in sorted(range(len(LINES)), key=lambda n: LINES[n][0])]
    assert all(a < b for a, b in zip(by_indent, by_indent[1:])), (
        f"LINE Left values ordered by rendered indent are {by_indent!r}, expected increasing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
