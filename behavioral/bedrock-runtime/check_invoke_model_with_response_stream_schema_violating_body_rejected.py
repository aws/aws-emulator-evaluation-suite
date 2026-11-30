"""invoke-model-with-response-stream-schema-violating-body-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-model-with-response-stream-schema-violating-body-rejected"
GROUP = "request-validation"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.nova-lite-v1:0"
_REFUSAL = (
    "Malformed input request: #/messages: expected type: JSONArray, found: String, "
    "please reformat your input and try again."
)


def _refusal(fn):
    """Return (code, message, HTTP status) of the refusal; an accepted call raises."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    stream = answer.get("body")
    if stream is not None:
        stream.close()
    raise AssertionError(f"expected the streaming invocation to be refused; it opened: {answer!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """InvokeModelWithResponseStream validates the native body against the model's schema before it
    opens the stream, naming the offending JSON path; the conforming neighbour streams a reply.

    Reference: https://docs.aws.amazon.com/nova/latest/userguide/using-invoke-api.html
    """
    rt = ctx.client("bedrock-runtime")
    config = {"inferenceConfig": {"maxTokens": 8, "temperature": 0}}

    code, message, status = _refusal(
        lambda: rt.invoke_model_with_response_stream(
            modelId=_MODEL,
            contentType="application/json",
            accept="application/json",
            body=json.dumps(dict(config, messages="Name a colour.")),
        )
    )
    assert (code, message) == ("ValidationException", _REFUSAL), (
        f"expected ValidationException {_REFUSAL!r}, got {code!r} {message!r}"
    )
    assert status == 400, f"expected HTTP 400 for the refusal, got {status!r}"

    answer = rt.invoke_model_with_response_stream(
        modelId=_MODEL,
        contentType="application/json",
        accept="application/json",
        body=json.dumps(
            dict(config, messages=[{"role": "user", "content": [{"text": "Name a colour."}]}])
        ),
    )
    events = []
    for part in answer["body"]:
        assert set(part) == {"chunk"}, f"expected only chunk events, got {sorted(part)!r}"
        events.append(json.loads(part["chunk"]["bytes"]))
    kinds = [next(iter(e)) for e in events]
    assert kinds and kinds[0] == "messageStart", f"expected the stream to open with messageStart: {kinds!r}"
    assert events[0]["messageStart"]["role"] == "assistant", f"unexpected role in {events[0]!r}"
    stops = [e["messageStop"] for e in events if "messageStop" in e]
    assert len(stops) == 1, f"expected exactly one messageStop, got {kinds!r}"
    text = "".join(
        e["contentBlockDelta"]["delta"].get("text", "") for e in events if "contentBlockDelta" in e
    )
    assert text.strip(), f"expected generated text in the deltas, got {text!r} from {kinds!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
