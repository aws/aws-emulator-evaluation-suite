"""detect-key-phrases-language-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detect-key-phrases-language-outside-enum-rejected"
GROUP = "validation"
SERVICES = ["comprehend"]

SENTENCE = "Der alte Leuchtturm an der Nordsee zieht jeden Sommer viele Besucher an."
ACCEPTED = "[hi, de, zh-TW, ko, pt, en, it, fr, zh, es, ar, ja]"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; an accepted call is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DetectKeyPhrases refuses a LanguageCode outside the documented set with ValidationException
    naming the set, and the same text under a listed code yields phrases its offsets select.

    Reference: https://docs.aws.amazon.com/comprehend/latest/dg/supported-languages.html
    """
    comprehend = ctx.client("comprehend")

    code, message = _refusal(lambda: comprehend.detect_key_phrases(Text=SENTENCE, LanguageCode="nl"))
    expected = (
        "1 validation error detected: Value at 'languageCode' failed to satisfy constraint: "
        f"Member must satisfy enum value set: {ACCEPTED}"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"an unlisted language code answered {code!r} {message!r}"
    )

    # Legal neighbour: only the language code changes, to one key phrases supports.
    phrases = comprehend.detect_key_phrases(Text=SENTENCE, LanguageCode="de")["KeyPhrases"]
    assert phrases, f"no key phrases were found in {SENTENCE!r}"
    for phrase in phrases:
        span = SENTENCE[phrase["BeginOffset"]:phrase["EndOffset"]]
        assert span == phrase["Text"], f"offsets of {phrase!r} select {span!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
