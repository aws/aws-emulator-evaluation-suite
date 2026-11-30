"""invoke-model-with-response-stream-temperature-above-one-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-model-with-response-stream-temperature-above-one-rejected"
GROUP = "streaming-rejections"
SERVICES = ["bedrock-runtime"]

MODEL = "amazon.nova-lite-v1:0"
TOKENS = 8


def _with_temperature(value: float) -> bytes:
    return json.dumps(
        {
            "messages": [{"role": "user", "content": [{"text": "List three fruits."}]}],
            "inferenceConfig": {"maxTokens": TOKENS, "temperature": value},
        }
    ).encode()


def _denied(call):
    try:
        res = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"temperature past the documented range opened a stream: {res!r}")


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A streaming Nova invoke with temperature 1.5 is refused naming the 0.0 to 1.0 range, while
    the boundary value 1.0 streams tokens up to its maxTokens budget.

    Reference: https://docs.aws.amazon.com/nova/latest/userguide/complete-request-schema.html
    """
    client = ctx.client("bedrock-runtime")

    outside = _denied(
        lambda: client.invoke_model_with_response_stream(
            modelId=MODEL, body=_with_temperature(1.5), contentType="application/json"
        )
    )
    assert outside == (
        "ValidationException",
        "Malformed input request: the provided temperature must be between 0.0 and 1.0, "
        "please reformat your input and try again.",
    ), f"temperature 1.5 answered {outside!r}"

    edge = client.invoke_model_with_response_stream(
        modelId=MODEL, body=_with_temperature(1.0), contentType="application/json"
    )
    got = [json.loads(e["chunk"]["bytes"]) for e in edge["body"]]
    deltas = [g for g in got if "contentBlockDelta" in g]
    assert deltas, f"temperature 1.0 streamed no content deltas: {got!r}"
    stop = [g["messageStop"]["stopReason"] for g in got if "messageStop" in g]
    assert len(stop) == 1, f"temperature 1.0 stream stop events: {stop!r}"
    spent = got[-1]["metadata"]["usage"]["outputTokens"]
    assert 0 < spent <= TOKENS, f"temperature 1.0 stream spent {spent!r} tokens of a {TOKENS} budget"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
