"""pcm-duration-grows-with-text-length-and-spans-word-marks."""
from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "pcm-duration-grows-with-text-length-and-spans-word-marks"
GROUP = "timing"
SERVICES = ["polly"]

_RATE = 16000
_CLAUSES = [
    "Seven quiet herons waded along the river bank.",
    "A ferry horn sounded twice across the harbour.",
    "Lanterns flickered on the pier until morning came.",
]


def _pcm_seconds(polly, text: str) -> float:
    resp = polly.synthesize_speech(
        Text=text, OutputFormat="pcm", SampleRate=str(_RATE), VoiceId="Joanna", Engine="standard"
    )
    assert resp["ContentType"] == "audio/pcm", f"pcm request answered {resp['ContentType']!r}"
    audio = resp["AudioStream"].read()
    assert len(audio) % 2 == 0, f"16-bit pcm stream has an odd byte count {len(audio)}"
    return len(audio) / (2 * _RATE)


def _word_marks(polly, text: str) -> list[dict]:
    resp = polly.synthesize_speech(
        Text=text, OutputFormat="json", SpeechMarkTypes=["word"], VoiceId="Joanna", Engine="standard"
    )
    body = resp["AudioStream"].read().decode("utf-8")
    return [json.loads(line) for line in body.splitlines() if line.strip()]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """PCM duration (bytes / 2 / rate) strictly grows as one, two and three sentences are spoken,
    and each stream lasts at least until the last word mark Polly reports for the same text.

    Reference: https://docs.aws.amazon.com/polly/latest/dg/output.html
    """
    polly = ctx.client("polly")
    texts = [" ".join(_CLAUSES[: n + 1]) for n in range(len(_CLAUSES))]
    durations = [_pcm_seconds(polly, t) for t in texts]
    assert durations[0] < durations[1] < durations[2], (
        f"pcm durations for 1, 2 and 3 sentences are not strictly increasing: {durations!r}"
    )
    for text, seconds in zip(texts, durations):
        marks = _word_marks(polly, text)
        words = [m for m in marks if m["type"] == "word"]
        expected = len(text.split())
        assert len(words) == expected, f"{len(words)} word marks for {expected} words in {text!r}"
        last_ms = words[-1]["time"]
        assert last_ms < seconds * 1000, (
            f"last word mark at {last_ms} ms falls after the end of the {seconds:.3f} s pcm stream"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
