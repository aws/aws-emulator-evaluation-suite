"""batch-detect-targeted-sentiment-results-follow-documents-across-reorder."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "batch-detect-targeted-sentiment-results-follow-documents-across-reorder"
GROUP = "batch"
SERVICES = ["comprehend"]

_DOCS = (
    "Maria thanked the pilot after the smooth landing in Lisbon.",
    "The landlord ignored every message about the broken heater.",
    "Our new teacher explained fractions with paper pizzas.",
)


def _mentions_by_document(resp, order):
    """Map each input document to the sorted (begin, end, text) of its mentions, keyed by the
    document the result's Index names, after checking every mention slices that document."""
    assert resp["ErrorList"] == [], f"expected an empty ErrorList, got {resp['ErrorList']!r}"
    indexes = sorted(r["Index"] for r in resp["ResultList"])
    assert indexes == list(range(len(order))), (
        f"expected one result per index 0..{len(order) - 1}, got indexes {indexes}"
    )
    found = {}
    for result in resp["ResultList"]:
        doc = order[result["Index"]]
        spans = []
        for entity in result["Entities"]:
            for m in entity["Mentions"]:
                piece = doc[m["BeginOffset"]:m["EndOffset"]]
                assert piece == m["Text"], (
                    f"mention {m['Text']!r} at {m['BeginOffset']}..{m['EndOffset']} slices "
                    f"{piece!r} out of the document at Index {result['Index']}"
                )
                spans.append((m["BeginOffset"], m["EndOffset"], m["Text"]))
        found[doc] = sorted(spans)
    return found


@tags("axis:happy-path", "cap:unclassified", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchDetectTargetedSentiment keys each result to its document by Index: every mention's
    offsets slice the document at that Index, and reordering the batch moves each document's
    mentions with it unchanged."""
    comprehend = ctx.client("comprehend")
    forward = list(_DOCS)
    rotated = [_DOCS[2], _DOCS[0], _DOCS[1]]

    first = _mentions_by_document(
        comprehend.batch_detect_targeted_sentiment(TextList=forward, LanguageCode="en"), forward
    )
    second = _mentions_by_document(
        comprehend.batch_detect_targeted_sentiment(TextList=rotated, LanguageCode="en"), rotated
    )

    assert first["Maria thanked the pilot after the smooth landing in Lisbon."], (
        "expected at least one mention in the first document, got none"
    )
    for doc in _DOCS:
        assert first[doc] == second[doc], (
            f"mentions of {doc!r} changed when the batch was reordered: "
            f"{first[doc]!r} then {second[doc]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
