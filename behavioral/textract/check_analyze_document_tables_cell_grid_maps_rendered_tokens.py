"""analyze-document-tables-cell-grid-maps-rendered-tokens."""
from __future__ import annotations

import io

from behavioral_harness import tags

CHECK = "analyze-document-tables-cell-grid-maps-rendered-tokens"
GROUP = "sync-data-plane"
SERVICES = ["textract"]

# One distinct word per cell, row-major; each is a plain dictionary word that OCR reads exactly.
GRID = (
    ("APPLE", "BRICK", "CLOUD"),
    ("DELTA", "EAGLE", "FROST"),
    ("GRAPE", "HONEY", "IVORY"),
)


def _grid_png() -> bytes:
    """A white page with a ruled 3x3 table, one large printed token centred in each cell."""
    from PIL import Image, ImageDraw, ImageFont

    font = ImageFont.load_default(size=44)
    cell_w, cell_h, margin = 340, 130, 80
    page = Image.new("L", (margin * 2 + cell_w * 3, margin * 2 + cell_h * 3), 255)
    pen = ImageDraw.Draw(page)
    for i in range(4):
        x = margin + i * cell_w
        y = margin + i * cell_h
        pen.line([(x, margin), (x, margin + cell_h * 3)], fill=0, width=4)
        pen.line([(margin, y), (margin + cell_w * 3, y)], fill=0, width=4)
    for r, row in enumerate(GRID):
        for c, token in enumerate(row):
            cx = margin + c * cell_w + cell_w // 2
            cy = margin + r * cell_h + cell_h // 2
            pen.text((cx, cy), token, fill=0, font=font, anchor="mm")
    out = io.BytesIO()
    page.save(out, format="PNG")
    return out.getvalue()


def _words_under(block: dict, by_id: dict) -> str:
    """The space-joined text of the WORD children of ``block``."""
    words = [
        by_id[i]["Text"]
        for rel in block.get("Relationships", [])
        if rel["Type"] == "CHILD"
        for i in rel["Ids"]
        if by_id[i]["BlockType"] == "WORD"
    ]
    return " ".join(words)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """AnalyzeDocument TABLES on a rendered 3x3 table returns CELLs, each a CHILD of a TABLE, whose
    1-based (RowIndex, ColumnIndex) carries the token rendered at that row and column and no other.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/how-it-works-tables.html
    """
    textract = ctx.client("textract")
    resp = textract.analyze_document(Document={"Bytes": _grid_png()}, FeatureTypes=["TABLES"])
    blocks = resp["Blocks"]
    by_id = {b["Id"]: b for b in blocks}

    tables = [b for b in blocks if b["BlockType"] == "TABLE"]
    assert tables, "no TABLE block for a ruled 3x3 grid"
    child_ids = {
        i for t in tables for rel in t.get("Relationships", []) if rel["Type"] == "CHILD"
        for i in rel["Ids"]
    }
    cells = [b for b in blocks if b["BlockType"] == "CELL"]
    orphans = [c for c in cells if c["Id"] not in child_ids]
    assert not orphans, f"{len(orphans)} CELL blocks are not CHILD of any TABLE block"

    want = {(r + 1, c + 1): tok for r, row in enumerate(GRID) for c, tok in enumerate(row)}
    got = {}
    for cell in cells:
        text = _words_under(cell, by_id).upper()
        got.setdefault((cell["RowIndex"], cell["ColumnIndex"]), []).append(text)
    # Each rendered token sits in the cell at its own (RowIndex, ColumnIndex) and in no other.
    for pos, token in sorted(want.items()):
        holders = sorted(p for p, texts in got.items() for t in texts if token in t.split())
        assert holders == [pos], f"token {token!r} rendered at {pos!r} was read in cells {holders!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
