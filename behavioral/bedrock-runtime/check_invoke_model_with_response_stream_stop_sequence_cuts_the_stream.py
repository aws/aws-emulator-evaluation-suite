"""invoke-model-with-response-stream-stop-sequence-cuts-the-stream."""
from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "invoke-model-with-response-stream-stop-sequence-cuts-the-stream"
GROUP = "streaming-generation"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.nova-lite-v1:0"
_PROMPT = (
    "Write the integers from 1 to 12 in ascending order, separated by single spaces. "
    "Output nothing else."
)
_STOP = "7"


def _streamed(brt, stop_sequences: list[str]) -> str:
    """Reassembled text of one greedy streamed Nova invocation, which ends in one messageStop."""
    config = {"maxTokens": 64, "temperature": 0.0, "topK": 1}
    if stop_sequences:
        config["stopSequences"] = stop_sequences
    body = {"messages": [{"role": "user", "content": [{"text": _PROMPT}]}], "inferenceConfig": config}
    resp = brt.invoke_model_with_response_stream(
        modelId=_MODEL, body=json.dumps(body).encode(),
        contentType="application/json", accept="application/json",
    )
    pieces, stops = [], []
    for event in resp["body"]:
        chunk = json.loads(event["chunk"]["bytes"])
        if "contentBlockDelta" in chunk:
            pieces.append(chunk["contentBlockDelta"]["delta"].get("text", ""))
        if "messageStop" in chunk:
            stops.append(chunk["messageStop"]["stopReason"])
    assert len(stops) == 1, f"expected one messageStop chunk, got {stops!r}"
    assert isinstance(stops[0], str) and stops[0], f"messageStop carried no stopReason: {stops!r}"
    return "".join(pieces)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A stopSequences entry ends a streamed native Nova generation at its first occurrence: the
    bounded stream is the unbounded one's text through the matched sequence, and nothing after it.

    Reference: https://docs.aws.amazon.com/nova/latest/userguide/complete-request-schema.html
    """
    brt = ctx.client("bedrock-runtime")

    full = _streamed(brt, [])
    at = full.find(_STOP)
    assert at >= 0, f"the unbounded request never produced {_STOP!r}: {full!r}"
    expected = full[: at + len(_STOP)]
    assert len(expected) < len(full), f"the unbounded request ended at {_STOP!r}: {full!r}"

    cut = _streamed(brt, [_STOP])
    assert cut == expected, (
        f"the stream bounded by {_STOP!r} should be the unbounded text through its first "
        f"{_STOP!r}, {expected!r}, got {cut!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
