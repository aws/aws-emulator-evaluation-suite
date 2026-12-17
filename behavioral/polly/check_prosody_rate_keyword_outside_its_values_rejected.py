"""prosody-rate-keyword-outside-its-values-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prosody-rate-keyword-outside-its-values-rejected"
GROUP = "ssml-attributes"
SERVICES = ["polly"]

_RATE = 16000
_REFUSED = '<prosody rate="glacial">'
_LEGAL = '<prosody rate="slow">'


def _doc(open_tag: str) -> str:
    if not open_tag:
        return "<speak>The tortoise crossed the finish line.</speak>"
    return f"<speak>{open_tag}The tortoise crossed the finish line.</prosody></speak>"


def _seconds(polly, ssml: str) -> float:
    resp = polly.synthesize_speech(
        Text=ssml,
        TextType="ssml",
        OutputFormat="pcm",
        SampleRate=str(_RATE),
        VoiceId="Joanna",
        Engine="standard",
    )
    return len(resp["AudioStream"].read()) / (2 * _RATE)


def _refusal(fn) -> tuple[str, str]:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A prosody rate keyword outside x-slow, slow, medium, fast and x-fast is refused as invalid
    SSML, while slow synthesizes and renders longer than the unmarked sentence.

    Reference: https://docs.aws.amazon.com/polly/latest/dg/prosody-tag.html
    """
    polly = ctx.client("polly")
    got = _refusal(lambda: _seconds(polly, _doc(_REFUSED)))
    assert got == ("InvalidSsmlException", "Invalid SSML request"), (
        f"{_doc(_REFUSED)!r} was answered with {got!r}"
    )
    baseline = _seconds(polly, _doc(""))
    legal = _seconds(polly, _doc(_LEGAL))
    assert legal > baseline, f"{_LEGAL} rendered {legal:.3f} s against {baseline:.3f} s without it"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
