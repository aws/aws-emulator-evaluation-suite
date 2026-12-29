"""batch-detect-targeted-sentiment-answers-entity-free-entries-beside-entity-entries."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-detect-targeted-sentiment-answers-entity-free-entries-beside-entity-entries"
GROUP = "batch"
SERVICES = ["comprehend"]

_TEXTS = [
    "Maria praised the new museum in Lisbon.",
    "\U0001f600\U0001f600\U0001f600",
    "...",
    "The harbor crew in Porto greeted every passenger warmly.",
]


def _throttle_safe(fn):
    """Call fn, backing off on ThrottlingException only, at most five attempts."""
    for attempt in range(5):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == 4:
                raise
            time.sleep(2**attempt)
    raise AssertionError("unreachable")


def _mentions(entities):
    return sorted(
        (m["Text"], m["BeginOffset"], m["EndOffset"]) for e in entities for m in e["Mentions"]
    )


@tags("axis:happy-path", "cap:unclassified", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A targeted-sentiment batch mixing sentences with emoji- and punctuation-only documents
    answers every Index with an empty ErrorList; each entry's mentions match the single call's.
    """
    comprehend = ctx.client("comprehend")
    batch = _throttle_safe(
        lambda: comprehend.batch_detect_targeted_sentiment(TextList=_TEXTS, LanguageCode="en")
    )
    assert batch["ErrorList"] == [], f"expected no refused entry, got {batch['ErrorList']!r}"
    results = batch["ResultList"]
    by_index = {r["Index"]: r["Entities"] for r in results}
    assert sorted(by_index) == list(range(len(_TEXTS))) and len(results) == len(_TEXTS), (
        f"expected one result for each of Index 0..{len(_TEXTS) - 1}, got {results!r}"
    )

    for index, text in enumerate(_TEXTS):
        got = _mentions(by_index[index])
        for mention, begin, end in got:
            assert text[begin:end] == mention, (
                f"entry {index}: mention {mention!r} at {begin}..{end} does not index {text!r}"
            )
        single = _throttle_safe(
            lambda t=text: comprehend.detect_targeted_sentiment(Text=t, LanguageCode="en")
        )
        assert got == _mentions(single["Entities"]), (
            f"entry {index}: batch mentions {got!r} differ from the single call's "
            f"{_mentions(single['Entities'])!r}"
        )

    assert by_index[1] == [] and by_index[2] == [], (
        f"entity-free entries answered {by_index[1]!r} and {by_index[2]!r}"
    )
    assert any(m[0] == "Lisbon" for m in _mentions(by_index[0])), f"entry 0: {by_index[0]!r}"
    assert any(m[0] == "Porto" for m in _mentions(by_index[3])), f"entry 3: {by_index[3]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
