"""invoke-model-stream-top-k-past-its-range-rejected-before-the-stream-opens."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError, EventStreamError

from behavioral_harness import tags

CHECK = "invoke-model-stream-top-k-past-its-range-rejected-before-the-stream-opens"
GROUP = "stream-validation"
SERVICES = ["bedrock-runtime"]

MODEL = "amazon.nova-lite-v1:0"
TOP_K_LIMIT = 128
_PROMPT = "Name one planet of the solar system in a single word."


def _body(top_k: int) -> str:
    return json.dumps({
        "messages": [{"role": "user", "content": [{"text": _PROMPT}]}],
        "inferenceConfig": {"maxTokens": 16, "temperature": 0.0, "topK": top_k},
    })


def _invoke(rt, top_k: int):
    return rt.invoke_model_with_response_stream(
        modelId=MODEL, contentType="application/json", accept="application/json", body=_body(top_k)
    )


def _chunks(resp) -> list[dict]:
    """The decoded JSON of every chunk event, in arrival order."""
    out = []
    for event in resp["body"]:
        assert set(event) == {"chunk"}, f"a successful stream carried a non-chunk event {event!r}"
        out.append(json.loads(event["chunk"]["bytes"]))
    return out


def _streamed_text(chunks: list[dict]) -> str:
    return "".join(
        c["contentBlockDelta"]["delta"].get("text", "") for c in chunks if "contentBlockDelta" in c
    )


def _refused_before_stream(fn) -> ClientError:
    """The ClientError the opening call raises; a returned stream fails, saying what it held."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc
    try:
        got = _chunks(resp)
    except EventStreamError as exc:
        raise AssertionError(
            f"the request was answered 200 and refused inside the stream as "
            f"{exc.response['Error']['Code']!r}, where AWS refuses it with a plain HTTP error"
        ) from exc
    raise AssertionError(f"the request was accepted and streamed {len(got)} chunk(s): {got!r}")


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """InvokeModelWithResponseStream with a Nova topK one past 128 is refused as HTTP 400
    ValidationException before a stream opens, while topK at 128 streams a billed generation.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_InvokeModelWithResponseStream.html
    """
    rt = ctx.client("bedrock-runtime")

    accepted = _chunks(_invoke(rt, TOP_K_LIMIT))
    assert _streamed_text(accepted).strip(), f"topK={TOP_K_LIMIT} streamed no text: {accepted!r}"
    usage = accepted[-1].get("metadata", {}).get("usage")
    assert usage and usage["outputTokens"] > 0, (
        f"the last chunk of an accepted stream must carry metadata usage billing output "
        f"tokens; got {accepted[-1]!r}"
    )

    exc = _refused_before_stream(lambda: _invoke(rt, TOP_K_LIMIT + 1))
    seen = (
        exc.response["ResponseMetadata"]["HTTPStatusCode"],
        exc.response["Error"]["Code"],
        exc.response["Error"]["Message"],
    )
    expected = (
        400,
        "ValidationException",
        f"Malformed input request: the provided topK must be between 1 and {TOP_K_LIMIT}, "
        "please reformat your input and try again.",
    )
    assert seen == expected, f"topK={TOP_K_LIMIT + 1} refusal was {seen!r}, expected {expected!r}"

    again = _chunks(_invoke(rt, TOP_K_LIMIT))
    assert _streamed_text(again).strip(), (
        f"after the refusal, the topK={TOP_K_LIMIT} request must stream text again: {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
