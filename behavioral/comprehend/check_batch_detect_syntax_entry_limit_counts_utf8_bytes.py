"""batch-detect-syntax-entry-limit-counts-utf8-bytes."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-detect-syntax-entry-limit-counts-utf8-bytes"
GROUP = "batch"
SERVICES = ["comprehend"]

_LIMIT_BYTES = 5000
_PLAIN = "The night train to Vienna departs from platform four."


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the batch was accepted instead of refused: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchDetectSyntax measures each entry's 5 KB limit in UTF-8 bytes: an entry of 2501 characters
    and 5001 bytes refuses the whole batch, while one of exactly 5000 bytes is analysed at its index.

    Reference: https://docs.aws.amazon.com/comprehend/latest/dg/guidelines-and-limits.html
    """
    comprehend = ctx.client("comprehend")
    # Two bytes per character, so the character count stays far below the byte count.
    at_limit = "é" * (_LIMIT_BYTES // 2)
    over_limit = at_limit + "a"

    refused = _refusal(lambda: comprehend.batch_detect_syntax(TextList=[_PLAIN, over_limit], LanguageCode="en"))
    expected = (
        "TextSizeLimitExceededException",
        f"Input text size exceeds limit. Max length of request text allowed is {_LIMIT_BYTES} bytes "
        f"while in this request the text size is {_LIMIT_BYTES + 1} bytes",
    )
    assert refused == expected, f"a 5001-byte entry was refused with {refused!r}"

    documents = [_PLAIN, at_limit]
    answer = comprehend.batch_detect_syntax(TextList=documents, LanguageCode="en")
    assert answer["ErrorList"] == [], f"the 5000-byte entry produced entry errors: {answer['ErrorList']!r}"
    indexes = [item["Index"] for item in answer["ResultList"]]
    assert indexes == [0, 1], f"the batch answered indexes {indexes!r}, expected [0, 1]"
    for item in answer["ResultList"]:
        source = documents[item["Index"]]
        tokens = item["SyntaxTokens"]
        assert tokens, f"entry {item['Index']} returned no syntax tokens"
        for token in tokens:
            span = source[token["BeginOffset"] : token["EndOffset"]]
            assert span == token["Text"], (
                f"entry {item['Index']}: token {token['Text'][:40]!r} has offsets "
                f"{token['BeginOffset']}-{token['EndOffset']}, which slice {span[:40]!r}"
            )
        last_end = max(token["EndOffset"] for token in tokens)
        assert last_end == len(source), (
            f"entry {item['Index']}: the last token ends at {last_end}, but the entry has {len(source)} characters"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
