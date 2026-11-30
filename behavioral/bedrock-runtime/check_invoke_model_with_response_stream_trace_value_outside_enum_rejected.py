"""invoke-model-with-response-stream-trace-value-outside-enum-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-model-with-response-stream-trace-value-outside-enum-rejected"
GROUP = "streaming-rejections"
SERVICES = ["bedrock-runtime"]

MODEL_ID = "amazon.nova-lite-v1:0"
NOT_A_MODE = "VERBOSE"
ACCEPTED_MODES = ("ENABLED", "ENABLED_FULL", "DISABLED")
TURN_EVENTS = {"messageStart", "contentBlockDelta", "contentBlockStop", "messageStop", "metadata"}


def _input() -> bytes:
    return json.dumps(
        {
            "messages": [{"role": "user", "content": [{"text": "Say the word blue."}]}],
            "inferenceConfig": {"maxTokens": 6, "temperature": 0},
        }
    ).encode()


def _caught(call):
    """Code and message of the refusal; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"X-Amzn-Bedrock-Trace {NOT_A_MODE!r} was accepted: {answer!r}")


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """The streaming invoke's trace header accepts only ENABLED, ENABLED_FULL and DISABLED: another
    value is refused naming the enum, and each of the three in its place streams a complete turn.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_InvokeModelWithResponseStream.html
    """
    br = ctx.client("bedrock-runtime")

    refusal = _caught(
        lambda: br.invoke_model_with_response_stream(
            modelId=MODEL_ID, body=_input(), contentType="application/json", trace=NOT_A_MODE
        )
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{NOT_A_MODE}' at 'trace' failed to satisfy constraint: "
        "Member must satisfy enum value set: [ENABLED, ENABLED_FULL, DISABLED]",
    )
    assert refusal == expected, f"trace {NOT_A_MODE!r} answered {refusal!r}"

    for mode in ACCEPTED_MODES:
        traced = br.invoke_model_with_response_stream(
            modelId=MODEL_ID, body=_input(), contentType="application/json", trace=mode
        )
        seen = [json.loads(item["chunk"]["bytes"]) for item in traced["body"]]
        kinds = [k for s in seen for k in s if k in TURN_EVENTS]
        assert kinds and kinds[0] == "messageStart" and kinds.count("messageStop") == 1, (
            f"trace {mode} stream carried event kinds {kinds!r}"
        )
        assert "contentBlockDelta" in kinds and kinds.index("messageStop") > kinds.index("contentBlockDelta"), (
            f"trace {mode} stream stopped before any content: {kinds!r}"
        )
        assert "metadata" in seen[-1], f"trace {mode} stream did not end on its metadata chunk: {seen[-1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
