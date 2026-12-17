"""ssml-break-strength-outside-its-values-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ssml-break-strength-outside-its-values-rejected"
GROUP = "ssml-attributes"
SERVICES = ["polly"]

_RATE = 16000
_REFUSED = '<break strength="loud"/>'
_LEGAL = '<break strength="x-strong"/>'
_MEDIUM = '<break strength="medium"/>'


def _doc(gap: str) -> str:
    return f"<speak>First comes the question{gap} then the answer.</speak>"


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
    """A <break strength> outside none, x-weak, weak, medium, strong and x-strong is refused as
    invalid SSML, while x-strong synthesizes and renders longer than medium, which renders longer
    than no break.

    Reference: https://docs.aws.amazon.com/polly/latest/dg/break-tag.html
    """
    polly = ctx.client("polly")
    got = _refusal(lambda: _seconds(polly, _doc(_REFUSED)))
    assert got == ("InvalidSsmlException", "Invalid SSML request"), (
        f"{_doc(_REFUSED)!r} was answered with {got!r}"
    )
    baseline = _seconds(polly, _doc(""))
    medium = _seconds(polly, _doc(_MEDIUM))
    legal = _seconds(polly, _doc(_LEGAL))
    assert legal > medium > baseline, (
        f"{_LEGAL} rendered {legal:.3f} s, {_MEDIUM} {medium:.3f} s and no break {baseline:.3f} s"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
