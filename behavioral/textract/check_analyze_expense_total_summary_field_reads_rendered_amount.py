"""analyze-expense-total-summary-field-reads-rendered-amount."""

from __future__ import annotations

import io

from behavioral_harness import tags

CHECK = "analyze-expense-total-summary-field-reads-rendered-amount"
GROUP = "sync-data-plane"
SERVICES = ["textract"]

# Label column, amount column: a short store receipt whose total is the only 12.34 on it.
RECEIPT = (
    ("CORNER MARKET", None),
    ("RECEIPT", None),
    ("BREAD", "3.10"),
    ("MILK", "4.25"),
    ("EGGS", "4.00"),
    ("SUBTOTAL", "11.35"),
    ("TAX", "0.99"),
    ("TOTAL", "12.34"),
)


def _receipt_png() -> bytes:
    """A receipt with labels at the left margin and amounts right-aligned in a second column."""
    from PIL import Image, ImageDraw, ImageFont

    font = ImageFont.load_default(size=44)
    page = Image.new("L", (1000, 140 + 100 * len(RECEIPT)), 255)
    pen = ImageDraw.Draw(page)
    for n, (label, amount) in enumerate(RECEIPT):
        y = 70 + n * 100
        pen.text((80, y), label, fill=0, font=font)
        if amount is not None:
            pen.text((920, y), amount, fill=0, font=font, anchor="ra")
    out = io.BytesIO()
    page.save(out, format="PNG")
    return out.getvalue()


def _amount(text: str) -> str:
    """A money string reduced to its digits and decimal point, so '$12.34' reads as '12.34'."""
    return "".join(ch for ch in text if ch.isdigit() or ch == ".")


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """AnalyzeExpense on a rendered receipt returns one expense document among whose TOTAL summary
    fields one has ValueDetection.Text reading the rendered total 12.34 (compared on its digits and
    decimal point only), on page 1.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/analyzing-document-expense.html
    """
    textract = ctx.client("textract")
    resp = textract.analyze_expense(Document={"Bytes": _receipt_png()})
    assert resp["DocumentMetadata"]["Pages"] == 1, (
        f"DocumentMetadata.Pages is {resp['DocumentMetadata']['Pages']!r}, expected 1"
    )
    docs = resp["ExpenseDocuments"]
    assert len(docs) == 1, f"expected one ExpenseDocument for one receipt, got {len(docs)}"

    fields = docs[0]["SummaryFields"]
    totals = [f for f in fields if f["Type"]["Text"] == "TOTAL"]
    types = sorted({f["Type"]["Text"] for f in fields})
    assert totals, f"no SummaryField of Type TOTAL; types returned {types!r}"
    values = [f["ValueDetection"]["Text"] for f in totals]
    on_total = [f for f in totals if _amount(f["ValueDetection"]["Text"]) == "12.34"]
    assert on_total, f"TOTAL ValueDetection texts {values!r} hold no 12.34"
    assert on_total[0]["PageNumber"] == 1, (
        f"TOTAL 12.34 on page {on_total[0]['PageNumber']!r}, expected 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
