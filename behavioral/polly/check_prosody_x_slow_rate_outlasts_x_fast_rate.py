"""prosody-x-slow-rate-outlasts-x-fast-rate."""
from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "prosody-x-slow-rate-outlasts-x-fast-rate"
GROUP = "timing"
SERVICES = ["polly"]

_RATE = 16000
_TEXT = "Morning light crept slowly over the distant hills and valleys."


def _ssml(rate: str) -> str:
    return f'<speak><prosody rate="{rate}">{_TEXT}</prosody></speak>'


def _seconds(polly, rate: str) -> float:
    resp = polly.synthesize_speech(
        Text=_ssml(rate), TextType="ssml", OutputFormat="pcm", SampleRate=str(_RATE),
        VoiceId="Joanna", Engine="standard",
    )
    return len(resp["AudioStream"].read()) / (2 * _RATE)


def _last_word_ms(polly, rate: str) -> int:
    resp = polly.synthesize_speech(
        Text=_ssml(rate), TextType="ssml", OutputFormat="json", SpeechMarkTypes=["word"],
        VoiceId="Joanna", Engine="standard",
    )
    body = resp["AudioStream"].read().decode("utf-8")
    marks = [json.loads(line) for line in body.splitlines() if line.strip()]
    assert len(marks) == len(_TEXT.split()), f"{len(marks)} word marks at rate {rate!r}"
    return marks[-1]["time"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The same sentence under <prosody rate="x-slow"> renders longer PCM than under "medium",
    which renders longer than "x-fast"; the last word mark moves in the same order.

    Reference: https://docs.aws.amazon.com/polly/latest/dg/prosody-tag.html
    """
    polly = ctx.client("polly")
    slow, medium, fast = (_seconds(polly, r) for r in ("x-slow", "medium", "x-fast"))
    assert slow > medium > fast, (
        f"pcm seconds x-slow={slow:.3f} medium={medium:.3f} x-fast={fast:.3f} are not ordered"
    )
    assert slow > 1.5 * fast, f"x-slow ({slow:.3f} s) is not well beyond x-fast ({fast:.3f} s)"
    marks = {r: _last_word_ms(polly, r) for r in ("x-slow", "medium", "x-fast")}
    assert marks["x-slow"] > marks["medium"] > marks["x-fast"], (
        f"last word mark times are not ordered by rate: {marks!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
