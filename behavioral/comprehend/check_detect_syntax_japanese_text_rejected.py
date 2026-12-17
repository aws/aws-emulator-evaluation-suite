"""detect-syntax-japanese-text-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detect-syntax-japanese-text-rejected"
GROUP = "language-support"
SERVICES = ["comprehend"]


def _refusal(call):
    """The (code, message) the call is refused with; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DetectSyntax refuses Japanese, a LanguageCode other Comprehend analyses accept, with
    ValidationException naming the six syntax languages, while Spanish text is tokenized.

    Reference: https://docs.aws.amazon.com/comprehend/latest/dg/supported-languages.html
    """
    comprehend = ctx.client("comprehend")
    spanish = "El perro come pan."
    tokens = comprehend.detect_syntax(Text=spanish, LanguageCode="es")["SyntaxTokens"]
    words = [spanish[t["BeginOffset"]:t["EndOffset"]] for t in tokens]
    assert words == [t["Text"] for t in tokens], f"token offsets do not index the text: {tokens!r}"
    assert "perro" in words, f"Spanish control did not tokenize 'perro': {words!r}"

    japanese = "犬はパンを食べます。"
    # The same text is accepted by an analysis that supports Japanese.
    phrases = comprehend.detect_key_phrases(Text=japanese, LanguageCode="ja")
    assert phrases["KeyPhrases"], f"Japanese key phrases came back empty: {phrases!r}"

    got = _refusal(lambda: comprehend.detect_syntax(Text=japanese, LanguageCode="ja"))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'languageCode' failed to satisfy constraint: "
        "Member must satisfy enum value set: [de, pt, en, it, fr, es]",
    )
    assert got == expected, f"expected {expected!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
