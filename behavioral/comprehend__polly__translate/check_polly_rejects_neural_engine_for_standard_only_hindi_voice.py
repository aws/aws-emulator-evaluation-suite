"""polly-rejects-neural-engine-for-standard-only-hindi-voice."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "polly-rejects-neural-engine-for-standard-only-hindi-voice"
GROUP = "speech-translation-chain"
SERVICES = ["comprehend", "polly", "translate"]

SENTENCE = "The old bridge crosses a wide river near the village."
LOCALE = "hi-IN"
STANDARD_ONLY_VOICE = "Aditi"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _top_language(comprehend, text: str) -> str:
    found = comprehend.detect_dominant_language(Text=text)["Languages"]
    assert found, f"no dominant language returned for {text!r}"
    return max(found, key=lambda item: item["Score"])["LanguageCode"]


@tags("axis:rejection", "cap:unclassified", "concern:data-plane", "concern:e2e", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Polly refuses a Hindi translation on the neural engine for a Hindi voice listed only for standard;
    the same voice and text on the standard engine return mp3 speech.

    Reference: https://docs.aws.amazon.com/polly/latest/dg/available-voices.html
    """
    translate = ctx.client("translate")
    comprehend = ctx.client("comprehend")
    polly = ctx.client("polly")

    out = translate.translate_text(Text=SENTENCE, SourceLanguageCode="en", TargetLanguageCode="hi")
    assert out["TargetLanguageCode"] == "hi", f"translation reported target {out['TargetLanguageCode']!r}"
    hindi = out["TranslatedText"]
    seen = _top_language(comprehend, hindi)
    assert seen == "hi", f"{hindi!r} detected as {seen!r}, not 'hi'"

    neural = {v["Id"] for v in polly.describe_voices(
        LanguageCode=LOCALE, Engine="neural", IncludeAdditionalLanguageCodes=True)["Voices"]}
    standard = {v["Id"] for v in polly.describe_voices(
        LanguageCode=LOCALE, Engine="standard", IncludeAdditionalLanguageCodes=True)["Voices"]}
    assert STANDARD_ONLY_VOICE in standard - neural, (
        f"{STANDARD_ONLY_VOICE} should list only for standard; standard={sorted(standard)!r} neural={sorted(neural)!r}"
    )

    code, message = _refusal(lambda: polly.synthesize_speech(
        Text=hindi, VoiceId=STANDARD_ONLY_VOICE, Engine="neural", LanguageCode=LOCALE, OutputFormat="mp3"
    ))
    assert code == "ValidationException", f"standard-only voice on neural refused with {code!r}: {message!r}"
    assert message == "This voice does not support the selected engine: neural", f"refusal message {message!r}"

    speech = polly.synthesize_speech(
        Text=hindi, VoiceId=STANDARD_ONLY_VOICE, Engine="standard", LanguageCode=LOCALE, OutputFormat="mp3"
    )
    audio = speech["AudioStream"].read()
    assert speech["ContentType"] == "audio/mpeg" and audio, (
        f"{STANDARD_ONLY_VOICE} on standard returned {speech['ContentType']!r} with {len(audio)} bytes"
    )
    assert speech["RequestCharacters"] == len(hindi), (
        f"{speech['RequestCharacters']!r} characters billed for the {len(hindi)} sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
