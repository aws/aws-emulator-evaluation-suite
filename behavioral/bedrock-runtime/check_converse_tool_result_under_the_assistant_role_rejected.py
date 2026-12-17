"""converse-tool-result-under-the-assistant-role-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "converse-tool-result-under-the-assistant-role-rejected"
GROUP = "overly-permissive"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.nova-lite-v1:0"
_TOOLS = [
    {
        "toolSpec": {
            "name": "lookup_locker_code",
            "description": "Return the door code of the numbered locker.",
            "inputSchema": {
                "json": {
                    "type": "object",
                    "properties": {"locker": {"type": "integer"}},
                    "required": ["locker"],
                }
            },
        }
    }
]
# A code the prompt never contains, so only the toolResult can put it in the answer.
_CODE = "8146"


def _refusal(call) -> tuple[str, str]:
    """Code and message of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(
        f"Converse accepted the conversation it should refuse; stopReason={answer.get('stopReason')!r}"
    )


def _result_turn(role: str, tool_use_id: str) -> dict:
    block = {"toolUseId": tool_use_id, "content": [{"text": f"The code is {_CODE}."}]}
    return {"role": role, "content": [{"toolResult": block}]}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A toolResult answering the model's toolUse must come back in a user turn: Converse refuses
    the same result under the assistant role, and the user-role result reaches the final answer.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ToolResultBlock.html
    """
    brt = ctx.client("bedrock-runtime")
    ask = {"role": "user", "content": [{"text": "Use the tool to get the door code of locker 12."}]}

    first = brt.converse(
        modelId=_MODEL,
        messages=[ask],
        toolConfig={"tools": _TOOLS, "toolChoice": {"tool": {"name": "lookup_locker_code"}}},
        inferenceConfig={"maxTokens": 200, "temperature": 0.0},
    )
    assert first["stopReason"] == "tool_use", f"forced tool turn ended {first['stopReason']!r}"
    calls = [b["toolUse"] for b in first["output"]["message"]["content"] if "toolUse" in b]
    assert len(calls) == 1, f"expected one toolUse block, got {first['output']['message']['content']!r}"
    use_id = calls[0]["toolUseId"]
    history = [ask, first["output"]["message"]]

    got = _refusal(
        lambda: brt.converse(
            modelId=_MODEL,
            messages=history + [_result_turn("assistant", use_id)],
            toolConfig={"tools": _TOOLS},
            inferenceConfig={"maxTokens": 200, "temperature": 0.0},
        )
    )
    assert got == (
        "ValidationException",
        "messages.1.content: Tool use blocks and tool result blocks cannot be provided in the same turn.",
    ), f"assistant-role toolResult refusal was {got!r}"

    final = brt.converse(
        modelId=_MODEL,
        messages=history + [_result_turn("user", use_id)],
        toolConfig={"tools": _TOOLS},
        inferenceConfig={"maxTokens": 200, "temperature": 0.0},
    )
    assert final["stopReason"] == "end_turn", f"user-role toolResult turn ended {final['stopReason']!r}"
    said = "".join(b.get("text", "") for b in final["output"]["message"]["content"])
    assert _CODE in said, f"the code from the toolResult ({_CODE}) is missing from the answer {said!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
