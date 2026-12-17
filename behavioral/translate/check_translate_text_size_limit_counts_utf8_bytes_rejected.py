"""translate-text-size-limit-counts-utf8-bytes-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "translate-text-size-limit-counts-utf8-bytes-rejected"
GROUP = "validation"
SERVICES = ["translate"]

# Every character of this sentence is three bytes in UTF-8; 303 copies make 9,999 bytes.
_UNIT = "今日は天気が良いです。"
_LIMIT_BYTES = 10000


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(
        f"a request over the byte limit was accepted: {str(result.get('TranslatedText'))[:200]!r}"
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """TranslateText bounds Text at 10,000 UTF-8 bytes, not characters: 10,000 bytes of Japanese
    (3,334 characters) translate, and one more byte is refused with TextSizeLimitExceededException.

    Reference: https://docs.aws.amazon.com/translate/latest/dg/what-is-limits.html
    """
    translate = ctx.client("translate")
    body = _UNIT * 303
    at_limit = body + "!"
    over_limit = body + "!!"
    assert len(at_limit.encode("utf-8")) == _LIMIT_BYTES, "the at-limit input must be 10,000 bytes"
    assert len(over_limit.encode("utf-8")) == _LIMIT_BYTES + 1, "the refused input must be 10,001 bytes"
    assert len(over_limit) < _LIMIT_BYTES // 2, "the refused input must be far under 10,000 characters"

    accepted = translate.translate_text(
        Text=at_limit, SourceLanguageCode="ja", TargetLanguageCode="en"
    )
    assert (accepted["SourceLanguageCode"], accepted["TargetLanguageCode"]) == ("ja", "en"), (
        f"at-limit request reported {accepted['SourceLanguageCode']!r} -> "
        f"{accepted['TargetLanguageCode']!r}"
    )
    english = accepted["TranslatedText"]
    assert any(c.isalpha() for c in english), (
        f"the 10,000-byte input came back with no text: {english[:200]!r}"
    )
    assert not any(0x3040 <= ord(c) <= 0x9FFF for c in english), (
        f"the English output still holds Japanese characters: {english[:200]!r}"
    )

    got = _refusal(
        lambda: translate.translate_text(
            Text=over_limit, SourceLanguageCode="ja", TargetLanguageCode="en"
        )
    )
    expected = (
        "TextSizeLimitExceededException",
        "Input text size exceeds limit. Max length of request text allowed is "
        f"{_LIMIT_BYTES} bytes while in this request the text size is {_LIMIT_BYTES + 1} bytes",
    )
    assert got == expected, f"10,001-byte request refused as {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
