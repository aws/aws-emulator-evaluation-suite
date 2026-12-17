"""converse-two-independent-lookups-arrive-as-separate-tool-use-blocks."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "converse-two-independent-lookups-arrive-as-separate-tool-use-blocks"
GROUP = "data-plane"
SERVICES = ["bedrock-runtime"]

MODEL_ID = "amazon.nova-lite-v1:0"
TOOL = "read_locker_code"
# Codes the model cannot know: they reach it only through the tool results.
CODES = {"AMBER": "4471", "COBALT": "9083"}

TOOL_CONFIG = {
    "tools": [
        {
            "toolSpec": {
                "name": TOOL,
                "description": "Returns the access code of one named locker.",
                "inputSchema": {
                    "json": {
                        "type": "object",
                        "properties": {
                            "locker": {"type": "string", "description": "Locker name in capitals."}
                        },
                        "required": ["locker"],
                    }
                },
            }
        }
    ],
    "toolChoice": {"any": {}},
}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Two independent lookups in one turn come back as two toolUse blocks with distinct ids and
    stopReason tool_use, and one user turn carrying both toolResults ends the turn using both values.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html
    """
    rt = ctx.client("bedrock-runtime")
    question = {
        "role": "user",
        "content": [
            {
                "text": "Look up the access codes of locker AMBER and locker COBALT. Call the "
                "tool once for each locker, both in this turn."
            }
        ],
    }
    first = rt.converse(
        modelId=MODEL_ID,
        messages=[question],
        toolConfig=TOOL_CONFIG,
        inferenceConfig={"maxTokens": 400, "temperature": 0},
    )
    message = first["output"]["message"]
    uses = [b["toolUse"] for b in message["content"] if "toolUse" in b]
    assert first["stopReason"] == "tool_use", (
        f"a turn requesting tools should end in 'tool_use'; got {first['stopReason']!r}"
    )
    assert len(uses) == 2, f"expected two toolUse blocks; got {len(uses)}: {message['content']!r}"
    assert {u["name"] for u in uses} == {TOOL}, f"unexpected tool names: {uses!r}"
    lockers = sorted(u["input"].get("locker") for u in uses)
    assert lockers == sorted(CODES), f"the two calls asked for {lockers!r}, expected {sorted(CODES)!r}"
    ids = [u["toolUseId"] for u in uses]
    assert len(set(ids)) == 2 and all(ids), f"toolUseIds must be present and distinct; got {ids!r}"

    results = {
        "role": "user",
        "content": [
            {
                "toolResult": {
                    "toolUseId": u["toolUseId"],
                    "content": [{"json": {"code": CODES[u["input"]["locker"]]}}],
                }
            }
            for u in uses
        ],
    }
    final = rt.converse(
        modelId=MODEL_ID,
        messages=[question, message, results],
        toolConfig={"tools": TOOL_CONFIG["tools"]},
        inferenceConfig={"maxTokens": 400, "temperature": 0},
    )
    blocks = final["output"]["message"]["content"]
    assert final["stopReason"] == "end_turn", (
        f"with both results supplied the turn should end; got {final['stopReason']!r}: {blocks!r}"
    )
    text = "".join(b.get("text", "") for b in blocks)
    missing = [c for c in CODES.values() if c not in text]
    assert not missing, f"the answer omits code(s) {missing!r} returned by the tool: {text!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
