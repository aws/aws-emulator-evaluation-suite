"""invoke-model-with-response-stream-unknown-model-id-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-model-with-response-stream-unknown-model-id-rejected"
GROUP = "streaming-rejections"
SERVICES = ["bedrock-runtime"]

KNOWN = "amazon.nova-lite-v1:0"
# Provider.name-version form that the modelId pattern admits, naming no model AWS offers.
UNKNOWN = "amazon.nova-imaginary-v9:0"


def _ask() -> bytes:
    return json.dumps(
        {
            "messages": [{"role": "user", "content": [{"text": "What is two plus two?"}]}],
            "inferenceConfig": {"maxTokens": 10, "temperature": 0},
        }
    ).encode()


def _error_of(call):
    try:
        returned = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"a model id AWS does not offer opened a stream: {returned!r}")


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A streaming invoke of a well-formed model id that names no offered model is refused with
    no stream; changing only the model id to an offered one streams the answer.
    """
    rt = ctx.client("bedrock-runtime")

    got = _error_of(
        lambda: rt.invoke_model_with_response_stream(
            modelId=UNKNOWN, body=_ask(), contentType="application/json"
        )
    )
    assert got == ("ValidationException", "The provided model identifier is invalid."), (
        f"unknown model id answered {got!r}"
    )

    ok = rt.invoke_model_with_response_stream(modelId=KNOWN, body=_ask(), contentType="application/json")
    parts = [json.loads(ev["chunk"]["bytes"]) for ev in ok["body"]]
    assert parts and parts[0].get("messageStart", {}).get("role") == "assistant", (
        f"control stream did not start an assistant message: {parts[:1]!r}"
    )
    texts = [p["contentBlockDelta"]["delta"].get("text", "") for p in parts if "contentBlockDelta" in p]
    assert any(t.strip() for t in texts), f"control stream carried no non-empty text delta: {parts!r}"
    stops = [p for p in parts if "messageStop" in p]
    assert len(stops) == 1, f"control stream carried {len(stops)} messageStop events: {parts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
