"""apply-guardrail-managed-profanity-output-only-lets-input-through."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apply-guardrail-managed-profanity-output-only-lets-input-through"
GROUP = "word-policy"
SERVICES = ["bedrock"]

_PROMPT_BLOCKED = "Prompt refused by policy."
_REPLY_BLOCKED = "Reply suppressed by policy."
_WORD = "shit"
_TEXT = f"Well, {_WORD}, the train left without us this morning."


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; any error other than the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await_ready(bc, gid: str) -> dict:
    deadline = time.monotonic() + 120.0
    while True:
        g = bc.get_guardrail(guardrailIdentifier=gid)
        if g["status"] == "READY":
            return g
        assert g["status"] != "FAILED", f"the guardrail reached FAILED: {g.get('statusReasons')!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"the guardrail is still {g['status']!r} after 120s")
        time.sleep(2)


def _delete_and_confirm(ctx, bc, gid: str) -> None:
    """Delete the guardrail and wait, within the cleanup time left, until it no longer reads."""
    bc.delete_guardrail(guardrailIdentifier=gid)
    left = ctx.time_left()
    deadline = time.monotonic() + (45.0 if left is None else max(5.0, min(45.0, left - 5.0)))
    while True:
        try:
            bc.get_guardrail(guardrailIdentifier=gid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise RuntimeError("the guardrail still reads at the end of the cleanup wait after DeleteGuardrail")
        time.sleep(2)


def _word_findings(resp: dict) -> list[tuple]:
    return [
        (m["type"], m["match"], m["action"])
        for a in resp["assessments"]
        for m in (a.get("wordPolicy") or {}).get("managedWordLists", [])
    ]


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With the managed profanity list enabled for outputs only, ApplyGuardrail lets profane INPUT
    through with no finding and blocks the same text as OUTPUT with the blocked-output message.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-word-filters.html
    """
    bc = ctx.client("bedrock")
    rt = ctx.client("bedrock-runtime")

    gid = bc.create_guardrail(
        name=ctx.unique_name("sim2real-outonly-"),
        blockedInputMessaging=_PROMPT_BLOCKED,
        blockedOutputsMessaging=_REPLY_BLOCKED,
        wordPolicyConfig={"managedWordListsConfig": [{
            "type": "PROFANITY",
            "inputEnabled": False, "inputAction": "BLOCK",
            "outputEnabled": True, "outputAction": "BLOCK",
        }]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )["guardrailId"]
    ctx.on_cleanup(_teardown(lambda: _delete_and_confirm(ctx, bc, gid), "ResourceNotFoundException"))
    conf = _await_ready(bc, gid)["wordPolicy"]["managedWordLists"]
    got = [(m["type"], m.get("inputEnabled"), m.get("outputEnabled")) for m in conf]
    assert got == [("PROFANITY", False, True)], f"GetGuardrail stored the managed list as {got!r}"

    as_input = rt.apply_guardrail(
        guardrailIdentifier=gid, guardrailVersion="DRAFT", source="INPUT",
        content=[{"text": {"text": _TEXT}}],
    )
    assert as_input["action"] == "NONE", f"profane INPUT drew action {as_input['action']!r}"
    assert _word_findings(as_input) == [], (
        f"an input-disabled list still reported {_word_findings(as_input)!r} on INPUT"
    )

    as_output = rt.apply_guardrail(
        guardrailIdentifier=gid, guardrailVersion="DRAFT", source="OUTPUT",
        content=[{"text": {"text": _TEXT}}],
    )
    assert as_output["action"] == "GUARDRAIL_INTERVENED", (
        f"profane OUTPUT drew action {as_output['action']!r}"
    )
    replaced = [o["text"] for o in as_output["outputs"]]
    assert replaced == [_REPLY_BLOCKED], f"blocked OUTPUT was replaced with {replaced!r}"
    assert _word_findings(as_output) == [("PROFANITY", _WORD, "BLOCKED")], (
        f"OUTPUT findings were {_word_findings(as_output)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
