"""viseme-marks-end-within-a-second-of-the-last-word-mark."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "viseme-marks-end-within-a-second-of-the-last-word-mark"
GROUP = "speech-marks"
SERVICES = ["polly"]

_TEXT = "Bright copper kettles hummed beside the open window."


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Visemes requested with word marks form a non-empty stream in non-decreasing time that
    holds only silence before the first word and ends at most 1 s after the last word mark.

    Reference: https://docs.aws.amazon.com/polly/latest/dg/sp-mks-example1.html
    """
    polly = ctx.client("polly")
    resp = polly.synthesize_speech(
        Text=_TEXT,
        OutputFormat="json",
        SpeechMarkTypes=["word", "viseme"],
        VoiceId="Joanna",
        Engine="standard",
    )
    body = resp["AudioStream"].read().decode("utf-8")
    marks = [json.loads(line) for line in body.splitlines() if line.strip()]
    words = [m["time"] for m in marks if m["type"] == "word"]
    viseme_marks = [m for m in marks if m["type"] == "viseme"]
    visemes = [m["time"] for m in viseme_marks]
    assert len(words) == len(_TEXT.split()), f"{len(words)} word marks for {_TEXT!r}"
    assert len(visemes) > len(words), f"{len(visemes)} visemes for {len(words)} words"
    assert visemes == sorted(visemes), f"viseme times go backwards: {visemes!r}"
    early = [m for m in viseme_marks if m["time"] < words[0] and m["value"] != "sil"]
    assert not early, f"non-silence visemes precede the first word at {words[0]} ms: {early!r}"
    assert visemes[-1] <= words[-1] + 1000, (
        f"last viseme at {visemes[-1]} ms is over 1 s after the last word mark at {words[-1]} ms"
    )
    assert any(t >= words[-1] for t in visemes), (
        f"no viseme at or after the last word mark ({words[-1]} ms): {visemes!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
