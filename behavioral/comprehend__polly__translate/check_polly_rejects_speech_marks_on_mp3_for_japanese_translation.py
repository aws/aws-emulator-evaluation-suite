"""polly-rejects-speech-marks-on-mp3-for-japanese-translation."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "polly-rejects-speech-marks-on-mp3-for-japanese-translation"
GROUP = "speech-translation-chain"
SERVICES = ["comprehend", "polly", "translate"]

SENTENCE = "The white cat sleeps on the warm floor of the kitchen."
LOCALE = "ja-JP"
VOICE = "Takumi"


def _rejected(fn) -> tuple[str, str]:
    """Code and message of the refusal; a call that succeeds raises with its result."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, returning {got!r}")


def _detect(comprehend, text: str) -> str:
    options = comprehend.detect_dominant_language(Text=text)["Languages"]
    assert options, f"no language detected in {text!r}"
    return max(options, key=lambda item: item["Score"])["LanguageCode"]


@tags(
    "axis:rejection",
    "cap:unclassified",
    "concern:data-plane",
    "concern:e2e",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Polly refuses word speech marks in mp3 for a Japanese translation; in json the marks' byte offsets
    slice the translated text to each word, and the same request without marks returns mp3 speech.

    Reference: https://docs.aws.amazon.com/polly/latest/dg/speechmarks.html
    """
    translate = ctx.client("translate")
    comprehend = ctx.client("comprehend")
    polly = ctx.client("polly")

    out = translate.translate_text(Text=SENTENCE, SourceLanguageCode="en", TargetLanguageCode="ja")
    assert out["TargetLanguageCode"] == "ja", (
        f"translation reported target {out['TargetLanguageCode']!r}"
    )
    japanese = out["TranslatedText"]
    found = _detect(comprehend, japanese)
    assert found == "ja", f"{japanese!r} detected as {found!r}"

    speak = {"Text": japanese, "VoiceId": VOICE, "Engine": "neural", "LanguageCode": LOCALE}
    code, message = _rejected(
        lambda: polly.synthesize_speech(OutputFormat="mp3", SpeechMarkTypes=["word"], **speak)
    )
    assert code == "MarksNotSupportedForFormatException", (
        f"marks on mp3 refused with {code!r}: {message!r}"
    )
    assert message == "Speech marks are not supported for this format", (
        f"refusal message {message!r}"
    )

    marks_reply = polly.synthesize_speech(OutputFormat="json", SpeechMarkTypes=["word"], **speak)
    assert marks_reply["ContentType"] == "application/x-json-stream", (
        f"marks type {marks_reply['ContentType']!r}"
    )
    marks = [
        json.loads(line)
        for line in marks_reply["AudioStream"].read().decode("utf-8").splitlines()
        if line
    ]
    assert marks, f"no word marks for {japanese!r}"
    # every character of the translation is multibyte and the ja-JP voice finds the word breaks itself
    encoded = japanese.encode("utf-8")
    sliced = [
        (m["type"], encoded[m["start"] : m["end"]].decode("utf-8"), m["value"]) for m in marks
    ]
    wrong = [s for s in sliced if s[0] != "word" or s[1] != s[2]]
    assert not wrong, f"marks whose type or byte offsets disagree with their value: {wrong!r}"

    speech = polly.synthesize_speech(OutputFormat="mp3", **speak)
    audio = speech["AudioStream"].read()
    assert speech["ContentType"] == "audio/mpeg" and audio, (
        f"mp3 reply {speech['ContentType']!r}, {len(audio)} bytes"
    )
    assert speech["RequestCharacters"] == len(japanese), (
        f"{speech['RequestCharacters']!r} characters billed for the {len(japanese)} sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
