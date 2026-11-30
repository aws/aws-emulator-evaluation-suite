"""converse-stream-top-k-past-its-range-rejected-before-the-stream-opens."""
from __future__ import annotations

from botocore.exceptions import ClientError, EventStreamError

from behavioral_harness import tags

CHECK = "converse-stream-top-k-past-its-range-rejected-before-the-stream-opens"
GROUP = "stream-validation"
SERVICES = ["bedrock-runtime"]

MODEL = "amazon.nova-lite-v1:0"
TOP_K_MAX = 128
_ASK = [{"role": "user", "content": [{"text": "Answer with one word: what colour is the sky?"}]}]
_RANGE_MESSAGE = (
    "The model returned the following errors: Malformed input request: the provided topK must "
    f"be between 1 and {TOP_K_MAX}, please reformat your input and try again."
)


def _open(rt, top_k: int):
    return rt.converse_stream(
        modelId=MODEL,
        messages=_ASK,
        inferenceConfig={"maxTokens": 16, "temperature": 0.0},
        additionalModelRequestFields={"inferenceConfig": {"topK": top_k}},
    )


def _read_stream(resp) -> tuple[list[str], str, str]:
    """Every event name in order, the streamed text and the stop reason."""
    names, text, stop = [], "", ""
    for event in resp["stream"]:
        (name,) = event.keys()
        names.append(name)
        if name == "contentBlockDelta":
            text += event[name]["delta"].get("text", "")
        elif name == "messageStop":
            stop = event[name]["stopReason"]
    return names, text, stop


def _refusal_at_open(fn) -> ClientError:
    """The error the opening call raises; a call that returns a stream fails here, naming it."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc
    try:
        names, _, _ = _read_stream(resp)
    except EventStreamError as exc:
        raise AssertionError(
            "the request opened a 200 event stream and was refused inside it as "
            f"{exc.response['Error']['Code']!r}; AWS refuses it before any stream opens"
        ) from exc
    raise AssertionError(f"the request was accepted and streamed events {names!r}")


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ConverseStream with a provider topK one past its 1..128 range answers HTTP 400
    ValidationException before any event stream opens; topK at the limit streams a full turn.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ConverseStream.html
    """
    rt = ctx.client("bedrock-runtime")

    names, text, stop = _read_stream(_open(rt, TOP_K_MAX))
    assert names[0] == "messageStart" and names[-1] == "metadata", (
        f"topK={TOP_K_MAX} must stream a whole turn from messageStart to metadata; got {names!r}"
    )
    assert stop in ("end_turn", "max_tokens") and text.strip(), (
        f"topK={TOP_K_MAX} must generate text; stopReason={stop!r} text={text!r}"
    )

    exc = _refusal_at_open(lambda: _open(rt, TOP_K_MAX + 1))
    status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    got = (status, exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert got == (400, "ValidationException", _RANGE_MESSAGE), (
        f"topK={TOP_K_MAX + 1} must be refused at the HTTP layer; got {got!r}"
    )

    names_again, text_again, _ = _read_stream(_open(rt, TOP_K_MAX))
    assert names_again[-1] == "metadata" and text_again.strip(), (
        f"after the refusal, topK={TOP_K_MAX} must stream again; events={names_again!r} "
        f"text={text_again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
