"""invoke-model-with-response-stream-unknown-guardrail-identifier-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-model-with-response-stream-unknown-guardrail-identifier-rejected"
GROUP = "streaming-rejections"
SERVICES = ["bedrock-runtime"]

MODEL = "amazon.nova-lite-v1:0"
BUDGET = 16
# Matches the GuardrailIdentifier pattern, but no guardrail of this id exists in the account.
GUARDRAIL_ID = "absentguardrail0"
INVALID_GUARDRAIL = "The provided guardrail identifier is invalid."


def _body() -> bytes:
    return json.dumps(
        {
            "messages": [{"role": "user", "content": [{"text": "Name one primary colour."}]}],
            "inferenceConfig": {"maxTokens": BUDGET, "temperature": 0},
        }
    ).encode()


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a stream that opens is a failure."""
    try:
        opened = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the stream was opened instead of being refused: {opened!r}")


def _drain(response) -> list[dict]:
    """Every chunk of the event stream, decoded from its JSON bytes."""
    events = []
    for event in response["body"]:
        assert "chunk" in event, f"stream carried a non-chunk event {sorted(event)!r}"
        events.append(json.loads(event["chunk"]["bytes"]))
    return events


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A streaming invoke naming a guardrail id the account does not hold is refused as an invalid
    identifier, with or without a version, before any event stream opens; without the guardrail
    headers the same request streams a complete turn.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_InvokeModelWithResponseStream.html
    """
    brt = ctx.client("bedrock-runtime")

    bare = _refusal(
        lambda: brt.invoke_model_with_response_stream(
            modelId=MODEL, body=_body(), contentType="application/json",
            guardrailIdentifier=GUARDRAIL_ID,
        )
    )
    assert bare == ("ValidationException", INVALID_GUARDRAIL), (
        f"unknown guardrail without a version answered {bare!r}"
    )
    versioned = _refusal(
        lambda: brt.invoke_model_with_response_stream(
            modelId=MODEL, body=_body(), contentType="application/json",
            guardrailIdentifier=GUARDRAIL_ID, guardrailVersion="1",
        )
    )
    assert versioned == ("ValidationException", INVALID_GUARDRAIL), (
        f"unknown guardrail at version 1 answered {versioned!r}"
    )

    control = brt.invoke_model_with_response_stream(
        modelId=MODEL, body=_body(), contentType="application/json"
    )
    events = _drain(control)
    stops = [e["messageStop"] for e in events if "messageStop" in e]
    assert len(stops) == 1, f"control stream carried {len(stops)} messageStop events: {events!r}"
    text = "".join(
        e["contentBlockDelta"]["delta"].get("text", "") for e in events if "contentBlockDelta" in e
    )
    assert text.strip(), f"control stream produced no text: {events!r}"
    usage = events[-1]["metadata"]["usage"]
    assert 1 <= usage["outputTokens"] <= BUDGET, (
        f"control reported {usage['outputTokens']!r} output tokens under a budget of {BUDGET}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
