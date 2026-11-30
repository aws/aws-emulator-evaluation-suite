"""batch-detect-targeted-sentiment-counts-member-size-in-utf8-bytes-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-detect-targeted-sentiment-counts-member-size-in-utf8-bytes-rejected"
GROUP = "batch"
SERVICES = ["comprehend"]

# Batch members are limited to 5 KB each:
# https://docs.aws.amazon.com/comprehend/latest/dg/guidelines-and-limits.html
_LIMIT = 5000
_PLAIN = "The bakery on the corner sells warm bread every morning."


def _refusal(fn):
    """The (code, message) of the ClientError fn raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the batch to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchDetectTargetedSentiment measures each member in UTF-8 bytes: a member of 2500
    two-byte characters (5000 bytes) is answered beside its sibling, and one more character
    refuses the whole batch with the byte count in the message."""
    comprehend = ctx.client("comprehend")
    at_limit = "é" * (_LIMIT // 2)
    over = at_limit + "é"
    assert len(at_limit.encode("utf-8")) == _LIMIT and len(over) < _LIMIT

    ok = comprehend.batch_detect_targeted_sentiment(TextList=[_PLAIN, at_limit], LanguageCode="en")
    assert ok["ErrorList"] == [], f"expected an empty ErrorList at the limit, got {ok['ErrorList']!r}"
    got = sorted(r["Index"] for r in ok["ResultList"])
    assert got == [0, 1], f"expected results at indexes [0, 1] at the limit, got {got}"

    code, message = _refusal(
        lambda: comprehend.batch_detect_targeted_sentiment(TextList=[_PLAIN, over], LanguageCode="en")
    )
    expected = (
        "TextSizeLimitExceededException",
        "Input text size exceeds limit. Max length of request text allowed is "
        f"{_LIMIT} bytes while in this request the text size is {len(over.encode('utf-8'))} bytes",
    )
    assert (code, message) == expected, f"expected {expected!r}, got {(code, message)!r}"

    alone = comprehend.batch_detect_targeted_sentiment(TextList=[_PLAIN], LanguageCode="en")
    assert alone["ErrorList"] == [], f"expected the sibling alone to be accepted, got {alone['ErrorList']!r}"
    assert [r["Index"] for r in alone["ResultList"]] == [0], (
        f"expected one result at index 0 for the sibling alone, got {alone['ResultList']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
