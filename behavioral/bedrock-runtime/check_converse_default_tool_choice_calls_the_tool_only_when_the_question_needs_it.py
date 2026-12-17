"""converse-default-tool-choice-calls-the-tool-only-when-the-question-needs-it."""
from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "converse-default-tool-choice-calls-the-tool-only-when-the-question-needs-it"
GROUP = "data-plane"
SERVICES = ["bedrock-runtime"]

MODEL_ID = "amazon.nova-lite-v1:0"
TOOL = "fetch_parcel_status"
PARCEL = "ZK-4419"

# No toolChoice is sent: the request relies on the documented default, auto.
TOOL_CONFIG = {
    "tools": [
        {
            "toolSpec": {
                "name": TOOL,
                "description": (
                    "Returns the live delivery status of a parcel from the carrier's private "
                    "tracking system. The status cannot be known without calling this tool."
                ),
                "inputSchema": {
                    "json": {
                        "type": "object",
                        "properties": {
                            "parcel_id": {"type": "string", "description": "The parcel id."}
                        },
                        "required": ["parcel_id"],
                    }
                },
            }
        }
    ]
}


def _ask(rt, question: str) -> dict:
    return rt.converse(
        modelId=MODEL_ID,
        messages=[{"role": "user", "content": [{"text": question}]}],
        toolConfig=TOOL_CONFIG,
        inferenceConfig={"maxTokens": 300, "temperature": 0},
    )


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With tools declared and no toolChoice, Converse ends in tool_use with a toolUse block for a
    question only the tool can answer, and in end_turn with the answer at content[0].text otherwise.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ToolChoice.html
    """
    rt = ctx.client("bedrock-runtime")

    needs_tool = _ask(rt, f"What is the current delivery status of parcel {PARCEL}?")
    blocks = needs_tool["output"]["message"]["content"]
    uses = [b["toolUse"] for b in blocks if "toolUse" in b]
    assert needs_tool["stopReason"] == "tool_use", (
        f"a question only the tool can answer should end in 'tool_use'; got "
        f"{needs_tool['stopReason']!r} with content {blocks!r}"
    )
    assert uses, f"stopReason was 'tool_use' but no toolUse block came back: {blocks!r}"
    assert all(u["name"] == TOOL for u in uses), (
        f"toolUse names were {[u['name'] for u in uses]!r}, expected only {TOOL!r}"
    )
    parcel = uses[0]["input"].get("parcel_id")
    assert isinstance(parcel, str) and PARCEL in parcel, (
        f"toolUse input was {uses[0]['input']!r}, expected a parcel_id naming {PARCEL!r}"
    )
    assert uses[0]["toolUseId"], f"the toolUse block carries no toolUseId: {uses[0]!r}"

    no_tool = _ask(rt, "What is 17 plus 25? Reply with only the number.")
    blocks = no_tool["output"]["message"]["content"]
    assert no_tool["stopReason"] == "end_turn", (
        f"a question the tool cannot help with should end in 'end_turn'; got "
        f"{no_tool['stopReason']!r} with content {blocks!r}"
    )
    assert not [b for b in blocks if "toolUse" in b], (
        f"the model requested a tool it did not need: {blocks!r}"
    )
    texts = [b["text"] for b in blocks if "text" in b]
    assert texts, f"the end_turn answer carries no text block: {blocks!r}"
    # With tools declared the model may open its text with a <thinking> preamble.
    answer = re.sub(r"<thinking>.*?</thinking>", "", " ".join(texts), flags=re.S)
    assert re.search(r"(?<!\d)42(?!\d)", answer), (
        f"the answer text {answer!r} does not contain the sum 42"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
