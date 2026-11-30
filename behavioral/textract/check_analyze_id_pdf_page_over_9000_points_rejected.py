"""analyze-id-pdf-page-over-9000-points-rejected."""
from __future__ import annotations

import importlib.util
import io

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "analyze-id-pdf-page-over-9000-points-rejected"
GROUP = "document-format"
SERVICES = ["textract"]

_MAX_POINTS = 9000


def _strip_pdf(width_pt: int) -> bytes:
    """A one-page white PDF ``width_pt`` points wide and 72 points tall."""
    from PIL import Image
    buf = io.BytesIO()
    Image.new("L", (width_pt, 72), 255).save(buf, format="PDF", resolution=72.0)
    return buf.getvalue()


def _denial(call):
    """The (code, message) of the refusal ``call`` raises; an accepted call raises."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"AnalyzeID accepted the page: {resp.get('DocumentMetadata')!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """AnalyzeID accepts a PDF page exactly 9000 points wide and refuses one 9001 points wide with
    UnsupportedDocumentException, alone or as the second page of a two-page request.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/limits-document.html
    """
    missing = [m for m in ("PIL",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    tx = ctx.client("textract")
    at_limit = _strip_pdf(_MAX_POINTS)
    over = _strip_pdf(_MAX_POINTS + 1)

    ok = tx.analyze_id(DocumentPages=[{"Bytes": at_limit}])
    assert ok["DocumentMetadata"]["Pages"] == 1, f"limit-width page {ok['DocumentMetadata']!r}"
    docs = ok["IdentityDocuments"]
    assert [d["DocumentIndex"] for d in docs] == [1], f"identity documents {len(docs)} returned"

    expected = ("UnsupportedDocumentException", "Request has unsupported document format")
    alone = _denial(lambda: tx.analyze_id(DocumentPages=[{"Bytes": over}]))
    assert alone == expected, f"a 9001-point page answered {alone!r}"

    paired = _denial(lambda: tx.analyze_id(DocumentPages=[{"Bytes": at_limit}, {"Bytes": over}]))
    assert paired == expected, f"a legal page paired with a 9001-point page answered {paired!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
