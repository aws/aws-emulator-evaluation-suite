"""apply-guardrail-word-disabled-on-input-still-blocks-as-output."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apply-guardrail-word-disabled-on-input-still-blocks-as-output"
GROUP = "guardrail-direction"
SERVICES = ["bedrock-runtime"]

_WORD = "quorvintal"
_PROMPT_REFUSAL = "Prompt withheld by policy."
_REPLY_REFUSAL = "Reply withheld by policy."


def _drop_guardrail(bedrock, guardrail_id: str):
    """Delete the guardrail; only its own not-found code counts as already gone."""

    def undo() -> None:
        try:
            bedrock.delete_guardrail(guardrailIdentifier=guardrail_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _await_ready(bedrock, guardrail_id: str, budget_s: float = 120.0) -> None:
    """Poll the DRAFT until it reports READY; raise on FAILED or when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        status = bedrock.get_guardrail(guardrailIdentifier=guardrail_id, guardrailVersion="DRAFT")["status"]
        if status == "READY":
            return
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"guardrail never became READY; last status {status!r}")
        time.sleep(2)


def _blocked_words(answer) -> list:
    """Every (match, action) pair the word policy reported, across all assessments."""
    pairs = []
    for assessment in answer.get("assessments", []):
        for entry in assessment.get("wordPolicy", {}).get("customWords", []):
            pairs.append((entry.get("match"), entry.get("action")))
    return pairs


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A custom word switched off for input but on for output passes the same text as INPUT and
    blocks it as OUTPUT, answering with the output refusal message rather than the input one.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ApplyGuardrail.html
    """
    bedrock = ctx.client("bedrock")
    runtime = ctx.client("bedrock-runtime")

    created = bedrock.create_guardrail(
        name=ctx.unique_name("sim2real-gr-dir-"),
        description="sim2real word filter enforced on model output only",
        wordPolicyConfig={
            "wordsConfig": [
                {
                    "text": _WORD,
                    "inputEnabled": False,
                    "inputAction": "BLOCK",
                    "outputEnabled": True,
                    "outputAction": "BLOCK",
                }
            ]
        },
        blockedInputMessaging=_PROMPT_REFUSAL,
        blockedOutputsMessaging=_REPLY_REFUSAL,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    guardrail_id = created["guardrailId"]
    ctx.on_cleanup(_drop_guardrail(bedrock, guardrail_id))
    _await_ready(bedrock, guardrail_id)

    stored = bedrock.get_guardrail(guardrailIdentifier=guardrail_id, guardrailVersion="DRAFT")
    words = stored["wordPolicy"]["words"]
    assert [(w["text"], w.get("inputEnabled"), w.get("outputEnabled")) for w in words] == [
        (_WORD, False, True)
    ], f"stored word policy {words!r}"

    text = f"The {_WORD} rollout begins after the Friday review."

    def apply(source: str, body: str):
        return runtime.apply_guardrail(
            guardrailIdentifier=guardrail_id,
            guardrailVersion="DRAFT",
            source=source,
            content=[{"text": {"text": body}}],
        )

    as_input = apply("INPUT", text)
    assert as_input["action"] == "NONE", (
        f"the input-disabled word intervened on INPUT: action={as_input['action']!r} "
        f"outputs={as_input['outputs']!r}"
    )
    assert as_input["outputs"] == [], f"INPUT pass returned outputs {as_input['outputs']!r}"
    assert _blocked_words(as_input) == [], f"INPUT reported word matches {_blocked_words(as_input)!r}"

    as_output = apply("OUTPUT", text)
    assert as_output["action"] == "GUARDRAIL_INTERVENED", (
        f"the output-enabled word did not intervene on OUTPUT: action={as_output['action']!r}"
    )
    assert [o["text"] for o in as_output["outputs"]] == [_REPLY_REFUSAL], (
        f"OUTPUT refusal outputs were {as_output['outputs']!r}, expected the output message only"
    )
    assert _blocked_words(as_output) == [(_WORD, "BLOCKED")], (
        f"OUTPUT word assessment {_blocked_words(as_output)!r}"
    )

    benign = apply("OUTPUT", "The rollout begins after the Friday review.")
    assert benign["action"] == "NONE", (
        f"text without the word intervened on OUTPUT: action={benign['action']!r} "
        f"outputs={benign['outputs']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
