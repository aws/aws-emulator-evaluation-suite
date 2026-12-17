"""rendered-image-matrix-text-reads-back-through-ocr-translation-and-entities."""

from __future__ import annotations

import io
import re

from behavioral_harness import tags

CHECK = "rendered-image-matrix-text-reads-back-through-ocr-translation-and-entities"
GROUP = "document-chain"
SERVICES = ["comprehend", "rekognition", "textract", "translate"]

# Each line is (kind, text): "date", "amount" and "email" lines carry the entity Comprehend
# must place on them; "plain" lines are the sentences sent through Translate.
_IMAGES = [
    (
        "vector",
        44,
        [
            ("plain", "the river runs past the old mill"),
            ("date", "the meeting is on the fourth of march"),
            ("amount", "the total cost is twelve dollars"),
        ],
    ),
    (
        "vector",
        30,
        [
            ("email", "please write to orders@example.com"),
            ("plain", "the green lamp stands on the desk"),
            ("amount", "the payment of forty dollars arrived"),
        ],
    ),
    (
        "pixel",
        4,
        [
            ("date", "the market opens on the ninth of june"),
            ("plain", "a wool coat keeps the cold away"),
        ],
    ),
    (
        "pixel",
        5,
        [
            ("email", "send the report to support@example.org"),
            ("amount", "the ticket price is seven dollars"),
            ("plain", "the garden is quiet in the evening"),
        ],
    ),
    (
        "vector",
        60,
        [
            ("date", "the library closes on the second of october"),
            ("plain", "the train leaves the station"),
        ],
    ),
]

_TABLE = [
    ["item", "count", "color"],
    ["apple", "three", "red"],
    ["lemon", "five", "yellow"],
    ["plum", "eight", "purple"],
]

_ENTITY_FOR = {"date": "DATE", "amount": "QUANTITY", "email": "EMAIL"}

# English thresholds on recovered text after _norm: share of a rendered line's distinct tokens
# found in the LINE blocks read for it, of an image's tokens found by Rekognition (lower for the
# scaled bitmap font), of table cells read exactly, and of date, amount and email lines carrying
# their entity type.
_TOKEN_RECALL = 0.8
_PIXEL_SCENE_RECALL = 0.7
_CELL_RECALL = 0.8
_ENTITY_RECALL = 0.75


def _norm(text: str) -> list[str]:
    """Lower case, every run of non-alphanumerics a separator."""
    return [t for t in re.split(r"[^a-z0-9]+", text.lower()) if t]


def _recall(want: list[str], got: list[str]) -> float:
    """Share of the distinct tokens in ``want`` that appear in ``got``."""
    return len(set(want) & set(got)) / len(set(want))


def _line_image(text: str, kind: str, size: int):
    from PIL import Image, ImageDraw, ImageFont

    if kind == "vector":
        font = ImageFont.load_default(size=size)
        scale = 1
    else:
        font = ImageFont.load_default_imagefont()
        scale = size
    left, top, right, bottom = ImageDraw.Draw(Image.new("L", (1, 1))).textbbox(
        (0, 0), text, font=font
    )
    img = Image.new("L", (right - left + 4, bottom - top + 4), 255)
    ImageDraw.Draw(img).text((2 - left, 2 - top), text, fill=0, font=font)
    if scale > 1:
        img = img.resize((img.width * scale, img.height * scale), Image.NEAREST)
    return img


def _page_png(kind: str, size: int, lines: list[str]) -> bytes:
    from PIL import Image

    rendered = [_line_image(t, kind, size) for t in lines]
    gap = max(r.height for r in rendered)
    width = max(r.width for r in rendered) + 160
    height = sum(r.height for r in rendered) + gap * (len(rendered) + 1)
    page = Image.new("L", (width, height), 255)
    y = gap
    for r in rendered:
        page.paste(r, (80, y))
        y += r.height + gap
    buf = io.BytesIO()
    page.save(buf, "PNG")
    return buf.getvalue()


def _table_png() -> bytes:
    from PIL import Image, ImageDraw, ImageFont

    font = ImageFont.load_default(size=36)
    cell_w, cell_h, margin = 300, 90, 60
    rows, cols = len(_TABLE), len(_TABLE[0])
    img = Image.new("L", (cols * cell_w + 2 * margin, rows * cell_h + 2 * margin), 255)
    draw = ImageDraw.Draw(img)
    for r in range(rows + 1):
        draw.line(
            [(margin, margin + r * cell_h), (margin + cols * cell_w, margin + r * cell_h)],
            fill=0,
            width=3,
        )
    for c in range(cols + 1):
        draw.line(
            [(margin + c * cell_w, margin), (margin + c * cell_w, margin + rows * cell_h)],
            fill=0,
            width=3,
        )
    for r, row in enumerate(_TABLE):
        for c, word in enumerate(row):
            draw.text((margin + c * cell_w + 24, margin + r * cell_h + 24), word, fill=0, font=font)
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


def _span_types(entities: list[dict], begin: int, end: int) -> set[str]:
    return {e["Type"] for e in entities if e["BeginOffset"] >= begin and e["EndOffset"] <= end}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """Text rendered in several fonts and sizes comes back from Textract as LINE blocks in rendered
    order and from Rekognition token for token; a ruled table returns its 4x3 cell grid; the
    recovered English yields DATE, QUANTITY and EMAIL entities and translates into Spanish.
    """
    textract = ctx.client("textract")
    rekognition = ctx.client("rekognition")
    comprehend = ctx.client("comprehend")
    translate = ctx.client("translate")

    entity_lines, entity_hits = 0, 0
    for idx, (kind, size, spec) in enumerate(_IMAGES):
        label = f"image {idx} ({kind} {size})"
        rendered = [text for _, text in spec]
        png = _page_png(kind, size, rendered)

        out = textract.detect_document_text(Document={"Bytes": png})
        assert out["DocumentMetadata"]["Pages"] == 1, (
            f"{label}: DocumentMetadata.Pages {out['DocumentMetadata']['Pages']!r}, expected 1"
        )
        by_id = {b["Id"]: b for b in out["Blocks"]}
        pages = [b for b in out["Blocks"] if b["BlockType"] == "PAGE"]
        assert len(pages) == 1, f"{label}: {len(pages)} PAGE blocks, expected 1"
        lines = [b for b in out["Blocks"] if b["BlockType"] == "LINE"]
        want = [_norm(t) for t in rendered]
        # Each LINE block belongs to the rendered line it shares most tokens with, so a rendered line
        # Textract splits in two is still read; the blocks must follow the rendered order.
        owner = []
        for pos, block in enumerate(lines):
            got = _norm(block["Text"])
            kids = [
                i
                for rel in block.get("Relationships", [])
                if rel["Type"] == "CHILD"
                for i in rel["Ids"]
            ]
            spelled = [
                t for i in kids if by_id[i]["BlockType"] == "WORD" for t in _norm(by_id[i]["Text"])
            ]
            assert spelled == got, (
                f"{label}: LINE {pos} WORD children spell {spelled!r}, LINE Text {got!r}"
            )
            shared = [len(set(got) & set(line)) for line in want]
            assert max(shared, default=0) > 0, (
                f"{label}: LINE {pos} {got!r} matches no rendered line"
            )
            owner.append(shared.index(max(shared)))
        assert owner == sorted(owner), (
            f"{label}: LINE blocks {[b['Text'] for b in lines]!r} read the rendered lines in order {owner!r}"
        )
        for n, line in enumerate(want):
            got = [
                t
                for block, o in zip(lines, owner, strict=True)
                if o == n
                for t in _norm(block["Text"])
            ]
            score = _recall(line, got)
            assert score >= _TOKEN_RECALL, (
                f"{label}: rendered line {n} {line!r} recovers {score:.2f} from LINE text {got!r}, "
                f"expected >= {_TOKEN_RECALL}"
            )
        tops = [
            [
                b["Geometry"]["BoundingBox"]["Top"]
                for b, o in zip(lines, owner, strict=True)
                if o == n
            ]
            for n in range(len(want))
        ]
        assert all(max(a) < min(b) for a, b in zip(tops, tops[1:], strict=False)), (
            f"{label}: LINE tops per rendered line {tops!r} do not descend the page in rendered order"
        )

        rek = rekognition.detect_text(Image={"Bytes": png})["TextDetections"]
        rek_tokens = [t for d in rek if d["Type"] == "LINE" for t in _norm(d["DetectedText"])]
        floor = _PIXEL_SCENE_RECALL if kind == "pixel" else _TOKEN_RECALL
        score = _recall([t for line in want for t in line], rek_tokens)
        assert score >= floor, (
            f"{label}: Rekognition DetectText recovers {score:.2f} of rendered tokens, expected >= {floor}"
        )

        recovered = [
            " ".join(b["Text"] for b, o in zip(lines, owner, strict=True) if o == n)
            for n in range(len(want))
        ]
        joined = "\n".join(recovered)
        starts, pos = [], 0
        for text in recovered:
            starts.append(pos)
            pos += len(text) + 1

        entities = comprehend.detect_entities(Text=joined, LanguageCode="en")["Entities"]
        pii = comprehend.detect_pii_entities(Text=joined, LanguageCode="en")["Entities"]
        for e in pii:
            if e["Type"] == "EMAIL":
                span = joined[e["BeginOffset"] : e["EndOffset"]]
                assert "@" in span, f"{label}: EMAIL PII span {span!r} holds no '@'"
        for (line_kind, _), begin, line in zip(spec, starts, recovered, strict=True):
            if line_kind not in _ENTITY_FOR:
                continue
            found = _span_types(pii if line_kind == "email" else entities, begin, begin + len(line))
            entity_lines += 1
            entity_hits += _ENTITY_FOR[line_kind] in found

        sentences = ". ".join(
            line for (k, _), line in zip(spec, recovered, strict=True) if k == "plain"
        )
        tr = translate.translate_text(
            Text=sentences, SourceLanguageCode="auto", TargetLanguageCode="es"
        )
        assert (tr["SourceLanguageCode"], tr["TargetLanguageCode"]) == ("en", "es"), (
            f"{label}: Translate language pair {(tr['SourceLanguageCode'], tr['TargetLanguageCode'])!r}"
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

    table = textract.analyze_document(Document={"Bytes": _table_png()}, FeatureTypes=["TABLES"])
    by_id = {b["Id"]: b for b in table["Blocks"]}
    tables = [b for b in table["Blocks"] if b["BlockType"] == "TABLE"]
    assert len(tables) == 1, f"AnalyzeDocument returned {len(tables)} TABLE blocks, expected 1"
    cell_ids = [
        i
        for rel in tables[0].get("Relationships", [])
        if rel["Type"] == "CHILD"
        for i in rel["Ids"]
    ]
    grid: dict[tuple[int, int], str] = {}
    for cid in cell_ids:
        cell = by_id[cid]
        assert cell["BlockType"] == "CELL", f"TABLE child is a {cell['BlockType']!r}, expected CELL"
        assert (cell["RowSpan"], cell["ColumnSpan"]) == (1, 1), (
            f"cell {cell['RowIndex']},{cell['ColumnIndex']} spans {(cell['RowSpan'], cell['ColumnSpan'])!r}"
        )
        word_ids = [
            i for rel in cell.get("Relationships", []) if rel["Type"] == "CHILD" for i in rel["Ids"]
        ]
        grid[(cell["RowIndex"], cell["ColumnIndex"])] = " ".join(
            t for i in word_ids if by_id[i]["BlockType"] == "WORD" for t in _norm(by_id[i]["Text"])
        )
    want_grid = {(r + 1, c + 1): w for r, row in enumerate(_TABLE) for c, w in enumerate(row)}
    assert sorted(grid) == sorted(want_grid) and len(cell_ids) == len(want_grid), (
        f"table cell indices {sorted(grid)!r} from {len(cell_ids)} cells, expected {sorted(want_grid)!r}"
    )
    exact = sum(grid[k] == w for k, w in want_grid.items())
    assert exact / len(want_grid) >= _CELL_RECALL, (
        f"{exact} of {len(want_grid)} table cells read as rendered, expected a share >= {_CELL_RECALL}: "
        f"{sorted(grid.items())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
