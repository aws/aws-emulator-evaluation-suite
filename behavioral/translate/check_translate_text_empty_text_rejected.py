"""translate-text-empty-text-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "translate-text-empty-text-rejected"
GROUP = "validation"
SERVICES = ["translate"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"empty Text was translated instead of refused: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """TranslateText refuses an empty Text with ValidationException saying its size is zero,
    while a one-word Text in the same language pair translates.
    """
    # The SDK's own length check would stop the empty request before it is sent.
    translate = ctx.client("translate", config=Config(parameter_validation=False))

    control = translate.translate_text(Text="water", SourceLanguageCode="en", TargetLanguageCode="es")
    word = control["TranslatedText"].strip().lower()
    assert word and word != "water", f"the one-word control came back as {word!r}"
    assert (control["SourceLanguageCode"], control["TargetLanguageCode"]) == ("en", "es"), (
        f"the control reported {control['SourceLanguageCode']!r} -> {control['TargetLanguageCode']!r}"
    )

    got = _refusal(
        lambda: translate.translate_text(Text="", SourceLanguageCode="en", TargetLanguageCode="es")
    )
    expected = (
        "ValidationException",
        "Text size cannot be zero.",
    )
    assert got == expected, f"empty Text refused as {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
