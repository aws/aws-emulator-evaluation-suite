"""invoke-model-response-stream-max-new-tokens-outside-range-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-model-response-stream-max-new-tokens-outside-range-rejected"
GROUP = "streaming"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.nova-lite-v1:0"
_CEILING = 10240
_RANGE = (
    f"Malformed input request: the provided maxTokens must be between 1 and {_CEILING}, "
    "please reformat your input and try again."
)


def _body(max_new_tokens: int) -> str:
    return json.dumps({
        "messages": [{"role": "user", "content": [{"text": "Count upward from one, forever."}]}],
        "inferenceConfig": {"max_new_tokens": max_new_tokens},
    })


def _stream(rt, max_new_tokens: int):
    return rt.invoke_model_with_response_stream(
        modelId=_MODEL, body=_body(max_new_tokens), contentType="application/json"
    )


def _refusal(rt, max_new_tokens: int):
    """(code, message) of the refused stream request; an opened stream raises."""
    try:
        response = _stream(rt, max_new_tokens)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    response["body"].close()
    raise AssertionError(f"max_new_tokens={max_new_tokens} opened a stream instead of being refused")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A streamed Nova request bounds max_new_tokens to 1..10240: 0 and 10241 are refused before the
    stream opens with one exact ValidationException, while 1 streams exactly one capped token and
    10240 opens a stream."""
    rt = ctx.client("bedrock-runtime")

    events = [json.loads(e["chunk"]["bytes"]) for e in _stream(rt, 1)["body"] if "chunk" in e]
    stops = [e["messageStop"]["stopReason"] for e in events if "messageStop" in e]
    assert stops == ["max_tokens"], f"max_new_tokens=1 should stop on max_tokens, got {stops!r}"
    usage = [e["metadata"]["usage"]["outputTokens"] for e in events if "metadata" in e]
    assert usage == [1], f"max_new_tokens=1 should report one output token, got {usage!r}"

    # The ceiling itself opens a stream; its first frame is a chunk, and the body is closed unread.
    ceiling = _stream(rt, _CEILING)
    status = ceiling["ResponseMetadata"]["HTTPStatusCode"]
    first = next(iter(ceiling["body"]))
    ceiling["body"].close()
    assert status == 200, f"max_new_tokens={_CEILING} should open a stream, got HTTP {status}"
    assert "chunk" in first, f"max_new_tokens={_CEILING}: first stream event was {sorted(first)!r}"

    for value in (0, _CEILING + 1):
        got = _refusal(rt, value)
        assert got == ("ValidationException", _RANGE), (
            f"max_new_tokens={value}: expected ('ValidationException', {_RANGE!r}), got {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
