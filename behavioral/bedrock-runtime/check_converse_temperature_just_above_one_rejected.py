"""converse-temperature-just-above-one-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "converse-temperature-just-above-one-rejected"
GROUP = "overly-permissive"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.nova-lite-v1:0"
_PROMPT = "Answer with the one word YES."


def _refusal(call) -> tuple[str, str]:
    """Code and message of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(
        f"Converse accepted the request it should refuse; stopReason={answer.get('stopReason')!r}"
    )


def _ask(brt, temperature: float):
    return brt.converse(
        modelId=_MODEL,
        messages=[{"role": "user", "content": [{"text": _PROMPT}]}],
        inferenceConfig={"maxTokens": 16, "temperature": temperature},
    )


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Converse serves inferenceConfig.temperature at its 1.0 maximum, and refuses 1.01, the first
    value past it, with ValidationException.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_InferenceConfiguration.html
    """
    brt = ctx.client("bedrock-runtime")

    at_max = _ask(brt, 1.0)
    assert at_max["stopReason"] == "end_turn", (
        f"temperature 1.0 should finish its turn; stopReason={at_max['stopReason']!r}"
    )
    words = "".join(b.get("text", "") for b in at_max["output"]["message"]["content"])
    assert words.strip(), f"temperature 1.0 returned no text block: {at_max['output']!r}"
    assert at_max["usage"]["outputTokens"] > 0, f"no output tokens at 1.0: {at_max['usage']!r}"

    got = _refusal(lambda: _ask(brt, 1.01))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '1.01' at 'inferenceConfig.temperature' failed to "
        "satisfy constraint: Member must have value less than or equal to 1",
    ), f"temperature 1.01 refusal was {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
