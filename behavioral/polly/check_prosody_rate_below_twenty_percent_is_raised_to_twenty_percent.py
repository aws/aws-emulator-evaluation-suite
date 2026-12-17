"""prosody-rate-below-twenty-percent-is-raised-to-twenty-percent."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "prosody-rate-below-twenty-percent-is-raised-to-twenty-percent"
GROUP = "timing"
SERVICES = ["polly"]

_RATE = 16000
_TEXT = "Each word is drawn out for the listener."
# The prosody tag documents rates from 20% to 200%; a lower percentage is spoken at 20%, not refused.


def _seconds(polly, rate: str) -> float:
    resp = polly.synthesize_speech(
        Text=f'<speak><prosody rate="{rate}">{_TEXT}</prosody></speak>',
        TextType="ssml",
        OutputFormat="pcm",
        SampleRate=str(_RATE),
        VoiceId="Joanna",
        Engine="standard",
    )
    return len(resp["AudioStream"].read()) / (2 * _RATE)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A prosody rate under the 20% minimum is accepted and spoken at 20%: 19% and 5% render the
    same length as 20%, which renders over twice as long as 100%.

    Reference: https://docs.aws.amazon.com/polly/latest/dg/prosody-tag.html
    """
    polly = ctx.client("polly")
    floor, normal = _seconds(polly, "20%"), _seconds(polly, "100%")
    assert floor > 2 * normal, f"rate 20% ({floor:.3f} s) is not over twice 100% ({normal:.3f} s)"
    for rate in ("19%", "5%"):
        below = _seconds(polly, rate)
        assert abs(below - floor) <= 0.1, (
            f"rate {rate} rendered {below:.3f} s, not the {floor:.3f} s of rate 20%"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
