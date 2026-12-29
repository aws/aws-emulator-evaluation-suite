"""batch-detect-syntax-answers-batch-whose-every-entry-has-no-token."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-detect-syntax-answers-batch-whose-every-entry-has-no-token"
GROUP = "batch"
SERVICES = ["comprehend"]

# A NUL, a private-use code point, two zero-width spaces and a byte order mark: none is a token.
_TOKENLESS = ["\x00", "\ue000", "\u200b\u200b", "\ufeff"]
_SENTENCE = "Seven quiet herons waded through the shallow river."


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


def _spans(tokens):
    return sorted((t["Text"], t["BeginOffset"], t["EndOffset"]) for t in tokens)


@tags("axis:happy-path", "cap:unclassified", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A syntax batch in which no entry holds a token is answered, not refused: every Index gets
    an empty SyntaxTokens list, as DetectSyntax answers it alone, and ErrorList stays empty.
    """
    comprehend = ctx.client("comprehend")

    # Control: a sentence in the same batch shape yields tokens that index its text.
    control = _throttle_safe(
        lambda: comprehend.batch_detect_syntax(TextList=[_SENTENCE], LanguageCode="en")
    )
    assert control["ErrorList"] == [], f"control batch refused an entry: {control['ErrorList']!r}"
    words = control["ResultList"][0]["SyntaxTokens"]
    assert [_SENTENCE[t["BeginOffset"]:t["EndOffset"]] for t in words] == [
        t["Text"] for t in words
    ] and "herons" in [t["Text"] for t in words], f"control tokens were {words!r}"

    batch = _throttle_safe(
        lambda: comprehend.batch_detect_syntax(TextList=_TOKENLESS, LanguageCode="en")
    )
    assert batch["ErrorList"] == [], f"expected no refused entry, got {batch['ErrorList']!r}"
    results = batch["ResultList"]
    by_index = {r["Index"]: r["SyntaxTokens"] for r in results}
    assert sorted(by_index) == list(range(len(_TOKENLESS))) and len(results) == len(_TOKENLESS), (
        f"expected one result for each of Index 0..{len(_TOKENLESS) - 1}, got {results!r}"
    )
    for index, text in enumerate(_TOKENLESS):
        assert by_index[index] == [], f"entry {index} {text!r} got tokens {by_index[index]!r}"
        single = _throttle_safe(
            lambda t=text: comprehend.detect_syntax(Text=t, LanguageCode="en")
        )
        assert _spans(single["SyntaxTokens"]) == _spans(by_index[index]), (
            f"entry {index} {text!r}: batch answered {by_index[index]!r}, "
            f"DetectSyntax answered {single['SyntaxTokens']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
