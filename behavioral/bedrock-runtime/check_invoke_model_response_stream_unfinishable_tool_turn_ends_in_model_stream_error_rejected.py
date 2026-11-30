"""invoke-model-response-stream-unfinishable-tool-turn-ends-in-model-stream-error-rejected."""
from __future__ import annotations

import base64
import json

import requests
from botocore.awsrequest import AWSResponse
from botocore.eventstream import EventStreamBuffer
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-model-response-stream-unfinishable-tool-turn-ends-in-model-stream-error-rejected"
GROUP = "event-stream"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.nova-lite-v1:0"
_FAILURE = (
    "Model produced invalid sequence as part of ToolUse. "
    "Please refer to the model tool use troubleshooting guide."
)
_TOOLS = {
    "tools": [
        {
            "toolSpec": {
                "name": "find_station",
                "description": "Find the nearest weather station to a town.",
                "inputSchema": {
                    "json": {
                        "type": "object",
                        "properties": {"town": {"type": "string"}},
                        "required": ["town"],
                    }
                },
            }
        }
    ],
    "toolChoice": {"tool": {"name": "find_station"}},
}
_ASK = [{"role": "user", "content": [{"text": "Which station is closest to Bergen?"}]}]


class _Body:
    """A fully read response body served back to botocore's parser."""

    def __init__(self, data: bytes):
        self._data = data

    def stream(self, *_, **__):
        yield self._data

    def read(self, *_, **__):
        return self._data

    def close(self) -> None:
        return None


def _capturing_client(ctx, operation: str):
    """A client whose OPERATION responses are also kept as raw bytes, one entry per call."""
    rt = ctx.client("bedrock-runtime")
    wire: list[tuple[int, bytes]] = []

    def send(request, **_):
        answer = requests.post(
            request.url,
            data=request.body,
            headers=dict(request.headers.items()),
            verify=ctx.http_verify,
            timeout=120,
        )
        wire.append((answer.status_code, answer.content))
        return AWSResponse(request.url, answer.status_code, answer.headers, _Body(answer.content))

    rt.meta.events.register(f"before-send.bedrock-runtime.{operation}", send)
    return rt, wire


def _frames(raw: bytes) -> list[tuple[dict, bytes]]:
    """Every event-stream message in ``raw``, each CRC-checked by the decoder."""
    buffer = EventStreamBuffer()
    buffer.add_data(raw)
    return [(dict(m.headers), m.payload) for m in buffer]


def _refusal(fn, drain):
    """(code, message) of the error the call or its stream raises; a clean finish fails."""
    try:
        drain(fn())
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call and its whole stream completed without an error")


def _drain(result) -> list[dict]:
    return [json.loads(event["chunk"]["bytes"]) for event in result["body"]]


def _body(max_tokens: int) -> str:
    return json.dumps(
        {"messages": _ASK, "toolConfig": _TOOLS, "inferenceConfig": {"maxTokens": max_tokens}}
    )


@tags("dp:endpoint", 
    "axis:rejection",
    "cap:c6",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A tool turn the model cannot finish ends InvokeModelWithResponseStream with a
    modelStreamErrorException frame inside an HTTP 200 stream, after which nothing follows.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_InvokeModelWithResponseStream.html
    """
    rt, wire = _capturing_client(ctx, "InvokeModelWithResponseStream")

    served = _drain(rt.invoke_model_with_response_stream(modelId=_MODEL, body=_body(400)))
    stops = [c["messageStop"]["stopReason"] for c in served if "messageStop" in c]
    assert stops == ["tool_use"], f"served chunks' messageStop reasons: {stops!r}"
    status, raw = wire[-1]
    good = _frames(raw)
    assert status == 200 and good and all(
        (h.get(":message-type"), h.get(":event-type")) == ("event", "chunk") for h, _ in good
    ), f"served stream: status {status!r}, frames {[h for h, _ in good]!r}"

    code, message = _refusal(
        lambda: rt.invoke_model_with_response_stream(modelId=_MODEL, body=_body(1)), _drain
    )
    assert (code, message) == ("modelStreamErrorException", _FAILURE), (
        f"a one-token forced tool turn drew {(code, message)!r}"
    )
    status, raw = wire[-1]
    assert status == 200, f"the refused turn's HTTP status was {status!r}; the error is in-stream"
    frames = _frames(raw)
    assert frames, "the refused turn's body held no event-stream frames"
    last_headers, last_payload = frames[-1]
    assert last_headers.get(":message-type") == "exception", (
        f"the stream's last frame is not an exception: {last_headers!r}"
    )
    assert last_headers.get(":exception-type") == "modelStreamErrorException", (
        f"last frame exception-type {last_headers.get(':exception-type')!r}"
    )
    assert json.loads(last_payload)["message"] == _FAILURE, f"last frame payload {last_payload!r}"
    chunks = []
    for headers, payload in frames[:-1]:
        assert (headers.get(":message-type"), headers.get(":event-type")) == ("event", "chunk"), (
            f"a frame before the exception is not a chunk event: {headers!r}"
        )
        chunks.append(json.loads(base64.b64decode(json.loads(payload)["bytes"])))
    assert not any("messageStop" in c for c in chunks), (
        f"the failed turn still reported a messageStop: {chunks!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
