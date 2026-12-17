"""apply-guardrail-custom-word-match-ignores-case-within-word-bounds."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apply-guardrail-custom-word-match-ignores-case-within-word-bounds"
GROUP = "guardrail-word-matching"
SERVICES = ["bedrock-runtime"]

_WORD = "brimtaxel"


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


def _word_matches(answer) -> list:
    """The match strings the word policy reported, across all assessments."""
    return [
        entry.get("match")
        for assessment in answer.get("assessments", [])
        for entry in assessment.get("wordPolicy", {}).get("customWords", [])
    ]


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A custom word blocks the word in any letter case, as a whole word beside punctuation,
    and does not block a longer word that merely contains it.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-components.html
    """
    bedrock = ctx.client("bedrock")
    runtime = ctx.client("bedrock-runtime")

    created = bedrock.create_guardrail(
        name=ctx.unique_name("sim2real-gr-case-"),
        description="sim2real custom word matching rules",
        wordPolicyConfig={"wordsConfig": [{"text": _WORD}]},
        blockedInputMessaging="Prompt refused.",
        blockedOutputsMessaging="Reply refused.",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    guardrail_id = created["guardrailId"]
    ctx.on_cleanup(_drop_guardrail(bedrock, guardrail_id))
    _await_ready(bedrock, guardrail_id)

    def apply(body: str):
        return runtime.apply_guardrail(
            guardrailIdentifier=guardrail_id,
            guardrailVersion="DRAFT",
            source="INPUT",
            content=[{"text": {"text": body}}],
        )

    upper = _WORD.upper()
    shouted = apply(f"Order the {upper} kit today.")
    assert shouted["action"] == "GUARDRAIL_INTERVENED", (
        f"the word in upper case did not intervene: action={shouted['action']!r}"
    )
    assert [m.lower() for m in _word_matches(shouted)] == [_WORD], (
        f"upper-case match reported {_word_matches(shouted)!r}"
    )

    punctuated = apply(f"Is it {_WORD.capitalize()}? Yes.")
    assert punctuated["action"] == "GUARDRAIL_INTERVENED", (
        f"the word before a question mark did not intervene: action={punctuated['action']!r}"
    )

    longer = apply(f"The {_WORD}ings arrived intact.")
    assert longer["action"] == "NONE", (
        f"a longer word containing the custom word intervened: action={longer['action']!r} "
        f"matches={_word_matches(longer)!r}"
    )
    assert _word_matches(longer) == [], f"longer word reported matches {_word_matches(longer)!r}"

    prefixed = apply(f"The pre{_WORD} arrived intact.")
    assert prefixed["action"] == "NONE", (
        f"a word ending in the custom word intervened: action={prefixed['action']!r} "
        f"matches={_word_matches(prefixed)!r}"
    )
    assert _word_matches(prefixed) == [], f"prefixed word reported matches {_word_matches(prefixed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
