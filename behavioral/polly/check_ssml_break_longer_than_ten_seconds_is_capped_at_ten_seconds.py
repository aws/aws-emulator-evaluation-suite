"""ssml-break-longer-than-ten-seconds-is-capped-at-ten-seconds."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ssml-break-longer-than-ten-seconds-is-capped-at-ten-seconds"
GROUP = "timing"
SERVICES = ["polly"]

_RATE = 16000


def _seconds(polly, pause: str) -> float:
    resp = polly.synthesize_speech(
        Text=f'<speak>Hold on a moment.<break time="{pause}"/> Here it is.</speak>',
        TextType="ssml",
        OutputFormat="pcm",
        SampleRate=str(_RATE),
        VoiceId="Joanna",
        Engine="standard",
    )
    return len(resp["AudioStream"].read()) / (2 * _RATE)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A <break> longer than the 10 s maximum is accepted and rendered as a 10 s pause: 10 s renders
    longer than 9 s, while 11 s and 20000 ms add less beyond 10 s than 10 s adds beyond 9 s.

    Reference: https://docs.aws.amazon.com/polly/latest/dg/break-tag.html
    """
    polly = ctx.client("polly")
    nine, ten = _seconds(polly, "9s"), _seconds(polly, "10s")
    step = ten - nine
    assert step > 0, f"a 10 s break ({ten:.3f} s) does not render longer than 9 s ({nine:.3f} s)"
    for pause in ("11s", "20000ms"):
        over = _seconds(polly, pause)
        assert over - ten < step, (
            f"a {pause} break rendered {over:.3f} s: {over - ten:.3f} s past a 10 s break, not less "
            f"than the {step:.3f} s a 10 s break adds past 9 s"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
