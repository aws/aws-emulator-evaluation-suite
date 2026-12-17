"""ssml-break-time-inserts-silence-and-shifts-sentence-marks."""

from __future__ import annotations

import json
import struct

from behavioral_harness import tags

CHECK = "ssml-break-time-inserts-silence-and-shifts-sentence-marks"
GROUP = "timing"
SERVICES = ["polly"]

_RATE = 16000
_FIRST = "The kettle began to whistle."
_SECOND = "Everyone hurried into the kitchen."
_QUIET = 100  # amplitude ceiling of a 16-bit sample counted as silence


def _ssml(gap: str) -> str:
    return f"<speak>{_FIRST}{gap} {_SECOND}</speak>"


def _pcm(polly, ssml: str) -> bytes:
    resp = polly.synthesize_speech(
        Text=ssml,
        TextType="ssml",
        OutputFormat="pcm",
        SampleRate=str(_RATE),
        VoiceId="Joanna",
        Engine="standard",
    )
    return resp["AudioStream"].read()


def _longest_quiet_run_s(audio: bytes) -> float:
    samples = struct.unpack(f"<{len(audio) // 2}h", audio[: len(audio) // 2 * 2])
    best = run = 0
    for s in samples:
        run = run + 1 if abs(s) <= _QUIET else 0
        best = max(best, run)
    return best / _RATE


def _sentence_times(polly, ssml: str) -> list[int]:
    resp = polly.synthesize_speech(
        Text=ssml,
        TextType="ssml",
        OutputFormat="json",
        SpeechMarkTypes=["sentence"],
        VoiceId="Joanna",
        Engine="standard",
    )
    body = resp["AudioStream"].read().decode("utf-8")
    return [json.loads(line)["time"] for line in body.splitlines() if line.strip()]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A <break time> between two sentences lengthens the PCM, the longest quiet run and the gap
    between the two sentence marks, each more for a 2 s break than for a 1 s break.

    Reference: https://docs.aws.amazon.com/polly/latest/dg/break-tag.html
    """
    polly = ctx.client("polly")
    gaps = ("", '<break time="1s"/>', '<break time="2s"/>')
    audio = [_pcm(polly, _ssml(g)) for g in gaps]
    lengths = [len(a) for a in audio]
    assert lengths[0] < lengths[1] < lengths[2], (
        f"pcm bytes for no break, 1 s and 2 s breaks are {lengths!r}, not strictly increasing"
    )
    quiet = [_longest_quiet_run_s(a) for a in audio]
    assert quiet[0] < quiet[1] < quiet[2], (
        f"longest quiet runs for no break, 1 s and 2 s breaks are {quiet!r} s, not strictly increasing"
    )
    marks = [_sentence_times(polly, _ssml(g)) for g in gaps]
    assert [len(m) for m in marks] == [2, 2, 2], f"expected two sentence marks each, got {marks!r}"
    spacing = [m[1] - m[0] for m in marks]
    assert spacing[0] < spacing[1] < spacing[2], (
        f"second sentence mark starts {spacing!r} ms after the first for no break, 1 s and 2 s "
        f"breaks, not strictly increasing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
