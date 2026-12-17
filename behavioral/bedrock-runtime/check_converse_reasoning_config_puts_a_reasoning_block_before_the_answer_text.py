"""converse-reasoning-config-puts-a-reasoning-block-before-the-answer-text."""
from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "converse-reasoning-config-puts-a-reasoning-block-before-the-answer-text"
GROUP = "data-plane"
SERVICES = ["bedrock-runtime"]

# The model is served on demand only through a system inference profile of the caller's geography.
MODEL = "amazon.nova-2-lite-v1:0"
GEO_PREFIX = {"us": "us", "eu": "eu"}
QUESTION = "What is 23 multiplied by 3? Reply with only the number."


def _ask(rt, profile: str, **extra) -> dict:
    return rt.converse(
        modelId=profile,
        messages=[{"role": "user", "content": [{"text": QUESTION}]}],
        inferenceConfig={"maxTokens": 2000},
        **extra,
    )


def _holds_answer(text: str) -> bool:
    return re.search(r"(?<!\d)69(?!\d)", text) is not None


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With reasoning enabled the assistant message holds a reasoningContent block followed by a
    text block with the answer; the same request without it returns the answer at content[0].text.

    Reference: https://docs.aws.amazon.com/nova/latest/nova2-userguide/extended-thinking.html
    """
    rt = ctx.client("bedrock-runtime")
    profile = f"{GEO_PREFIX[ctx.region.split('-')[0]]}.{MODEL}"

    plain = _ask(rt, profile)
    blocks = plain["output"]["message"]["content"]
    assert plain["stopReason"] == "end_turn", f"stopReason was {plain['stopReason']!r}: {blocks!r}"
    assert not [b for b in blocks if "reasoningContent" in b], (
        f"reasoning was not requested, yet a reasoningContent block came back: {blocks!r}"
    )
    assert "text" in blocks[0], f"content[0] is not a text block: {blocks[0]!r}"
    assert _holds_answer(blocks[0]["text"]), (
        f"content[0].text {blocks[0]['text']!r} does not contain the product 69"
    )

    reasoned = _ask(
        rt,
        profile,
        additionalModelRequestFields={
            "reasoningConfig": {"type": "enabled", "maxReasoningEffort": "low"}
        },
    )
    blocks = reasoned["output"]["message"]["content"]
    kinds = [sorted(b)[0] for b in blocks]
    assert reasoned["stopReason"] == "end_turn", (
        f"stopReason was {reasoned['stopReason']!r}: {blocks!r}"
    )
    assert kinds == ["reasoningContent", "text"], (
        f"expected a reasoningContent block then a text block; got block kinds {kinds!r}"
    )
    assert "text" in blocks[0]["reasoningContent"]["reasoningText"], (
        f"the reasoning block carries no reasoningText.text: {blocks[0]!r}"
    )
    assert _holds_answer(blocks[1]["text"]), (
        f"the answer block {blocks[1]['text']!r} does not contain the product 69"
    )
    usage = reasoned["usage"]
    assert usage["totalTokens"] == usage["inputTokens"] + usage["outputTokens"], (
        f"usage does not add up: {usage!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
