"""batch-detect-targeted-sentiment-spanish-batch-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-detect-targeted-sentiment-spanish-batch-rejected"
GROUP = "batch"
SERVICES = ["comprehend"]

_SPANISH = ["El tren llegó tarde a la estación.", "Los vecinos celebraron la fiesta del barrio."]
_ENGLISH = ["The train reached the station late.", "The neighbours enjoyed the street party."]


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


def _refusal(fn):
    """The (code, message) fn is refused with; an unexpected success raises with its answer."""
    try:
        answer = _throttle_safe(fn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchDetectTargetedSentiment refuses a Spanish batch as a whole with ValidationException
    naming English as its only language, while BatchDetectSentiment answers the same Spanish batch
    and the targeted batch answers English."""
    comprehend = ctx.client("comprehend")

    sentiment = _throttle_safe(
        lambda: comprehend.batch_detect_sentiment(TextList=_SPANISH, LanguageCode="es")
    )
    assert sentiment["ErrorList"] == [], f"Spanish sentiment batch: {sentiment['ErrorList']!r}"
    assert sorted(r["Index"] for r in sentiment["ResultList"]) == [0, 1], (
        f"Spanish sentiment batch answered {sentiment['ResultList']!r}"
    )

    got = _refusal(
        lambda: comprehend.batch_detect_targeted_sentiment(TextList=_SPANISH, LanguageCode="es")
    )
    expected = (
        "ValidationException",
        "Value 'es' at 'languageCode'failed to satisfy constraint: "
        "Member must satisfy enum value set: [en]",
    )
    assert got == expected, f"expected {expected!r}, got {got!r}"

    english = _throttle_safe(
        lambda: comprehend.batch_detect_targeted_sentiment(TextList=_ENGLISH, LanguageCode="en")
    )
    assert english["ErrorList"] == [], f"English targeted batch: {english['ErrorList']!r}"
    by_index = {r["Index"]: r["Entities"] for r in english["ResultList"]}
    assert sorted(by_index) == [0, 1], f"English targeted batch answered {english['ResultList']!r}"
    for index, text in enumerate(_ENGLISH):
        for entity in by_index[index]:
            for mention in entity["Mentions"]:
                span = text[mention["BeginOffset"] : mention["EndOffset"]]
                assert mention["Text"] == span, (
                    f"entry {index}: mention {mention['Text']!r} does not index {text!r} ({span!r})"
                )
    first = {m["Text"] for e in by_index[0] for m in e["Mentions"]}
    assert first & {"train", "station"}, f"entry 0 named neither train nor station: {first!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
