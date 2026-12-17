"""ssml-break-time-with-unknown-unit-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ssml-break-time-with-unknown-unit-rejected"
GROUP = "ssml-attributes"
SERVICES = ["polly"]

_RATE = 16000
_REFUSED = ('<break time="2h"/>', '<break time="2m"/>')
_LEGAL = '<break time="2s"/>'
_SHORTER = '<break time="1s"/>'


def _doc(gap: str) -> str:
    return f"<speak>First comes the question.{gap} Then the answer.</speak>"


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
    """A <break time> in a unit other than s or ms (h, m) is refused as invalid SSML, while the same
    document with a 2 s break synthesizes and renders longer than with a 1 s break or none.

    Reference: https://docs.aws.amazon.com/polly/latest/dg/break-tag.html
    """
    polly = ctx.client("polly")
    for refused in _REFUSED:
        doc = _doc(refused)
        got = _refusal(lambda doc=doc: _seconds(polly, doc))
        assert got == ("InvalidSsmlException", "Invalid SSML request"), (
            f"{_doc(refused)!r} was answered with {got!r}"
        )
    baseline = _seconds(polly, _doc(""))
    shorter = _seconds(polly, _doc(_SHORTER))
    legal = _seconds(polly, _doc(_LEGAL))
    assert baseline < shorter < legal, (
        f"no break {baseline:.3f} s, {_SHORTER} {shorter:.3f} s, {_LEGAL} {legal:.3f} s: "
        f"not strictly increasing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
