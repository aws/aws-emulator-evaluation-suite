"""invoke-model-with-response-stream-malformed-json-body-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-model-with-response-stream-malformed-json-body-rejected"
GROUP = "streaming-rejections"
SERVICES = ["bedrock-runtime"]

MODEL = "amazon.nova-lite-v1:0"
PROMPT = {
    "messages": [{"role": "user", "content": [{"text": "Count from one to three."}]}],
    "inferenceConfig": {"maxTokens": 20, "temperature": 0},
}


def _code_and_message(call):
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"truncated JSON was accepted; the response was {out!r}")


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A streaming invoke whose body is the valid request cut short, so not parseable JSON, is
    refused as malformed input; the same request uncut streams its reply text to completion.
    """
    client = ctx.client("bedrock-runtime")
    whole = json.dumps(PROMPT)
    cut = whole[: len(whole) - 3]

    refused = _code_and_message(
        lambda: client.invoke_model_with_response_stream(
            modelId=MODEL, body=cut.encode(), contentType="application/json"
        )
    )
    assert refused == (
        "ValidationException",
        "Malformed input request, please reformat your input and try again.",
    ), f"truncated JSON body answered {refused!r}"

    reply = client.invoke_model_with_response_stream(
        modelId=MODEL, body=whole.encode(), contentType="application/json"
    )
    assert reply["contentType"] == "application/json", f"control content type {reply['contentType']!r}"
    decoded = [json.loads(e["chunk"]["bytes"]) for e in reply["body"]]
    pieces = [d["contentBlockDelta"]["delta"]["text"] for d in decoded if "contentBlockDelta" in d]
    assert "".join(pieces).strip(), f"control streamed no text: {decoded!r}"
    stop_events = [d for d in decoded if "messageStop" in d]
    assert len(stop_events) == 1, f"control stream had {len(stop_events)} messageStop chunks: {decoded!r}"
    counted = decoded[-1]["metadata"]["usage"]["inputTokens"]
    assert counted > 0, f"control reported {counted!r} input tokens for a non-empty prompt"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
