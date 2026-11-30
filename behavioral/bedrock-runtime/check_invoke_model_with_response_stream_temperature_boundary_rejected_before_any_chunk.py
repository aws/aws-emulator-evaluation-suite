"""invoke-model-with-response-stream-temperature-boundary-rejected-before-any-chunk."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-model-with-response-stream-temperature-boundary-rejected-before-any-chunk"
GROUP = "streaming-validation"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.nova-lite-v1:0"
_TEMPERATURE_REFUSAL = (
    "Malformed input request: the provided temperature must be between 0.0 and 1.0, "
    "please reformat your input and try again."
)


def _nova_body(temperature: float) -> bytes:
    prompt = {"role": "user", "content": [{"text": "Reply with the single word: ready"}]}
    return json.dumps(
        {"messages": [prompt], "inferenceConfig": {"maxTokens": 16, "temperature": temperature}}
    ).encode()


def _stream_events(brt, temperature: float) -> list[dict]:
    """Every decoded chunk of one streamed invocation, in arrival order."""
    resp = brt.invoke_model_with_response_stream(
        modelId=_MODEL, body=_nova_body(temperature),
        contentType="application/json", accept="application/json",
    )
    events = []
    for event in resp["body"]:
        assert "chunk" in event, f"the stream carried a non-chunk event {sorted(event)!r}"
        events.append(json.loads(event["chunk"]["bytes"]))
    return events


def _assert_complete(events: list[dict], label: str) -> None:
    text = "".join(
        e["contentBlockDelta"]["delta"].get("text", "") for e in events if "contentBlockDelta" in e
    )
    assert text.strip(), f"{label}: the stream delivered no generated text in {len(events)} chunks"
    stops = [e["messageStop"] for e in events if "messageStop" in e]
    assert len(stops) == 1, f"{label}: expected exactly one messageStop chunk, got {len(stops)}"


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, chunks delivered) of a refused stream; an accepted stream raises."""
    delivered = 0
    try:
        resp = fn()
        for _ in resp["body"]:
            delivered += 1
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"], delivered
    raise AssertionError(f"the streamed invocation was accepted and delivered {delivered} events")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A streamed Nova invocation accepts temperature 1.0, its documented upper bound, and refuses
    1.01 with a ValidationException before the stream delivers a single chunk.

    Reference: https://docs.aws.amazon.com/nova/latest/userguide/complete-request-schema.html
    """
    brt = ctx.client("bedrock-runtime")

    _assert_complete(_stream_events(brt, 0.5), "positive control at temperature 0.5")

    code, message, delivered = _refusal(
        lambda: brt.invoke_model_with_response_stream(
            modelId=_MODEL, body=_nova_body(1.01),
            contentType="application/json", accept="application/json",
        )
    )
    assert (code, message) == ("ValidationException", _TEMPERATURE_REFUSAL), (
        f"temperature 1.01 was refused as {code!r}: {message!r}"
    )
    assert delivered == 0, f"the refused stream delivered {delivered} events before failing"

    _assert_complete(_stream_events(brt, 1.0), "the bound itself, temperature 1.0")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
