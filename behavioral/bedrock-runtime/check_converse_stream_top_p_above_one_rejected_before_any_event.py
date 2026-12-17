"""converse-stream-top-p-above-one-rejected-before-any-event."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "converse-stream-top-p-above-one-rejected-before-any-event"
GROUP = "streaming"
SERVICES = ["bedrock-runtime"]

TEXT_MODEL = "amazon.nova-lite-v1:0"
_PROMPT = "Count from one to five in words, separated by single spaces, with nothing else."


def _open(rt, top_p: float):
    return rt.converse_stream(
        modelId=TEXT_MODEL,
        messages=[{"role": "user", "content": [{"text": _PROMPT}]}],
        inferenceConfig={"maxTokens": 32, "temperature": 0.0, "topP": top_p},
    )


def _drain(response) -> list[dict]:
    return list(response["stream"])


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ConverseStream streams text deltas at topP 1.0 and refuses topP 1.01 on the initial
    response, with a ValidationException naming the bound, before any stream event exists.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ConverseStream.html
    """
    rt = ctx.client("bedrock-runtime")

    events = _drain(_open(rt, 1.0))
    kinds = [next(iter(e)) for e in events]
    assert kinds and kinds[0] == "messageStart", f"the in-range stream must open with messageStart; {kinds!r}"
    deltas = [e["contentBlockDelta"]["delta"] for e in events if "contentBlockDelta" in e]
    assert any(d.get("text") for d in deltas), f"the in-range stream must carry text deltas; {kinds!r}"
    stops = [e["messageStop"]["stopReason"] for e in events if "messageStop" in e]
    assert stops == ["end_turn"], f"one messageStop ending the turn was expected; got {stops!r}"

    refused = None
    try:
        opened = _open(rt, 1.01)
    except ClientError as err:
        refused = err
    else:
        late = _drain(opened)
        raise AssertionError(
            f"topP=1.01 must be refused before the stream opens; it opened and carried "
            f"{[next(iter(e)) for e in late]!r}"
        )
    got = (refused.response["Error"]["Code"], refused.response["Error"].get("Message", ""))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '1.01' at 'inferenceConfig.topP' failed to satisfy "
        "constraint: Member must have value less than or equal to 1",
    ), f"topP=1.01 is one step past the maximum of 1; got {got!r}"
    status = refused.response["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 400, f"the refusal must be the HTTP response itself, status 400; got {status!r}"

    events = _drain(_open(rt, 1.0))
    stops = [e["messageStop"]["stopReason"] for e in events if "messageStop" in e]
    assert stops == ["end_turn"], f"the in-range stream must still be served after the refusal; {stops!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
