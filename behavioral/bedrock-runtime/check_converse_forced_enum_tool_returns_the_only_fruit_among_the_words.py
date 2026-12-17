"""converse-forced-enum-tool-returns-the-only-fruit-among-the-words."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "converse-forced-enum-tool-returns-the-only-fruit-among-the-words"
GROUP = "computed-output"
SERVICES = ["bedrock-runtime"]

# Specific toolChoice is a per-model capability, so the model is pinned.
MODEL_ID = "amazon.nova-lite-v1:0"
_TOOL = "report_word"
# Two fixed word lists, each with its one fruit away from either end and at a different index, so
# neither a first, a last nor any one fixed position is right in both.
_ROUNDS = (
    (["granite", "violin", "harbor", "mango", "pencil", "tundra"], "mango"),
    (["cobalt", "lemon", "saddle", "glacier", "teapot", "ferry"], "lemon"),
)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A forced tool whose argument is an enum of six words returns exactly the one fruit among them,
    in two lists that place the fruit at different indexes, so a positional pick fails a round.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/tool-use.html
    """
    positions = {words.index(fruit) for words, fruit in _ROUNDS}
    assert len(positions) == len(_ROUNDS), "each round must place its fruit at another index"
    rt = ctx.client("bedrock-runtime")
    for words, fruit in _ROUNDS:
        assert words.index(fruit) not in (0, len(words) - 1), "the fruit must sit inside the list"
        _round(rt, words, fruit)


def _round(rt, words: list[str], fruit: str) -> None:
    schema = {
        "type": "object",
        "properties": {"word": {"type": "string", "enum": words}},
        "required": ["word"],
    }
    prompt = (
        "Exactly one of these words names a fruit: "
        + ", ".join(words)
        + ". Report that word with the tool."
    )

    resp = rt.converse(
        modelId=MODEL_ID,
        messages=[{"role": "user", "content": [{"text": prompt}]}],
        inferenceConfig={"maxTokens": 300, "temperature": 0.0},
        toolConfig={
            "tools": [
                {
                    "toolSpec": {
                        "name": _TOOL,
                        "description": "Report the chosen word.",
                        "inputSchema": {"json": schema},
                    }
                }
            ],
            "toolChoice": {"tool": {"name": _TOOL}},
        },
    )

    assert resp["stopReason"] == "tool_use", (
        f"a forced toolChoice must end the turn with stopReason 'tool_use'; "
        f"got {resp['stopReason']!r}"
    )
    uses = [b["toolUse"] for b in resp["output"]["message"]["content"] if "toolUse" in b]
    assert len(uses) == 1, f"expected exactly one toolUse block; got {len(uses)}: {uses!r}"
    assert uses[0]["name"] == _TOOL, (
        f"the forced tool {_TOOL!r} must be the one requested; got {uses[0]['name']!r}"
    )
    assert uses[0]["toolUseId"], f"the toolUse block must carry a toolUseId; got {uses[0]!r}"
    assert uses[0]["input"] == {"word": fruit}, (
        f"the tool input must be exactly {{'word': {fruit!r}}}, the only fruit among "
        f"{words!r}; got {uses[0]['input']!r}"
    )

    usage = resp["usage"]
    assert usage["totalTokens"] == usage["inputTokens"] + usage["outputTokens"], (
        f"usage.totalTokens must equal inputTokens + outputTokens; got {usage!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
