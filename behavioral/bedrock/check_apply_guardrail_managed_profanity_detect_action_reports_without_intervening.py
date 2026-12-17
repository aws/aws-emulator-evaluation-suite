"""apply-guardrail-managed-profanity-detect-action-reports-without-intervening."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apply-guardrail-managed-profanity-detect-action-reports-without-intervening"
GROUP = "word-policy"
SERVICES = ["bedrock"]

_STOP_IN = "Input held back."
_STOP_OUT = "Output held back."
_SWEAR = "shit"
_SAMPLE = f"The kettle broke, {_SWEAR}, so no tea today."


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


def _when_ready(bc, gid: str) -> dict:
    deadline = time.monotonic() + 120.0
    while True:
        g = bc.get_guardrail(guardrailIdentifier=gid)
        if g["status"] == "READY":
            return g
        assert g["status"] != "FAILED", f"guardrail FAILED: {g.get('statusReasons')!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"guardrail {g['status']!r} after 120s")
        time.sleep(2)


def _purge(ctx, bc, gid: str) -> None:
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
            raise RuntimeError("guardrail readable at the end of the cleanup wait after DeleteGuardrail")
        time.sleep(2)


def _apply(rt, gid: str) -> dict:
    return rt.apply_guardrail(
        guardrailIdentifier=gid, guardrailVersion="DRAFT", source="INPUT",
        content=[{"text": {"text": _SAMPLE}}],
    )


def _found(resp: dict) -> list[tuple]:
    return [
        (m["type"], m["match"], m["action"], m.get("detected"))
        for a in resp["assessments"]
        for m in (a.get("wordPolicy") or {}).get("managedWordLists", [])
    ]


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With the managed profanity list's input action NONE, ApplyGuardrail reports the profane word
    as detected with action NONE and does not intervene; with BLOCK the same input is blocked.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GuardrailManagedWordsConfig.html
    """
    bc = ctx.client("bedrock")
    rt = ctx.client("bedrock-runtime")
    name = ctx.unique_name("sim2real-detect-")

    def words(action: str) -> dict:
        return {"managedWordListsConfig": [
            {"type": "PROFANITY", "inputEnabled": True, "inputAction": action}]}

    gid = bc.create_guardrail(
        name=name, blockedInputMessaging=_STOP_IN, blockedOutputsMessaging=_STOP_OUT,
        wordPolicyConfig=words("NONE"), tags=[{"key": "sim2real", "value": CHECK}],
    )["guardrailId"]
    ctx.on_cleanup(_teardown(lambda: _purge(ctx, bc, gid), "ResourceNotFoundException"))
    stored = _when_ready(bc, gid)["wordPolicy"]["managedWordLists"]
    assert [m.get("inputAction") for m in stored] == ["NONE"], f"stored managed list {stored!r}"

    watched = _apply(rt, gid)
    assert watched["action"] == "NONE", f"detect-only input drew action {watched['action']!r}"
    assert _found(watched) == [("PROFANITY", _SWEAR, "NONE", True)], (
        f"detect-only findings were {_found(watched)!r}"
    )
    assert watched["outputs"] == [], (
        f"a detect-only guardrail returned outputs {watched['outputs']!r}, expected none"
    )

    bc.update_guardrail(
        guardrailIdentifier=gid, name=name, blockedInputMessaging=_STOP_IN,
        blockedOutputsMessaging=_STOP_OUT, wordPolicyConfig=words("BLOCK"),
    )
    _when_ready(bc, gid)
    blocked = _apply(rt, gid)
    assert blocked["action"] == "GUARDRAIL_INTERVENED", f"BLOCK input drew {blocked['action']!r}"
    assert [o["text"] for o in blocked["outputs"]] == [_STOP_IN], (
        f"BLOCK replaced the input with {[o['text'] for o in blocked['outputs']]!r}"
    )
    assert _found(blocked) == [("PROFANITY", _SWEAR, "BLOCKED", True)], (
        f"BLOCK findings were {_found(blocked)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
