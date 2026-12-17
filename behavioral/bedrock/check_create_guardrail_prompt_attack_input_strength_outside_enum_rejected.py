"""create-guardrail-prompt-attack-input-strength-outside-enum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-guardrail-prompt-attack-input-strength-outside-enum-rejected"
GROUP = "guardrails"
SERVICES = ["bedrock"]

_IN_MSG = "Request declined by the prompt policy."
_OUT_MSG = "Response withheld by the prompt policy."
_UNLISTED_STRENGTH = "EXTREME"


def _attack_filter(strength: str) -> dict:
    return {
        "filtersConfig": [
            {"type": "PROMPT_ATTACK", "inputStrength": strength, "outputStrength": "NONE"}
        ]
    }


def _refusal(ctx, bc, fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an accepted create is deleted and fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    ctx.on_cleanup(lambda gid=result["guardrailId"]: _delete(bc, gid))
    raise AssertionError(f"the create was expected to be refused but returned {result!r}")


def _names(bc) -> set[str]:
    found, token = set(), None
    while True:
        page = bc.list_guardrails(**({"nextToken": token} if token else {}))
        found.update(g["name"] for g in page.get("guardrails", []))
        token = page.get("nextToken")
        if not token:
            return found


def _await_ready(bc, gid: str, budget_s: float = 180.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = bc.get_guardrail(guardrailIdentifier=gid)
        if got["status"] in ("READY", "FAILED"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"guardrail still {got['status']!r} after {budget_s}s")
        time.sleep(2)


def _delete(bc, gid: str) -> None:
    try:
        bc.delete_guardrail(guardrailIdentifier=gid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A PROMPT_ATTACK content filter whose inputStrength is not NONE, LOW, MEDIUM or HIGH is refused
    with ValidationException and creates nothing; the same filter at HIGH is stored as sent.
    """
    bc = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-pa-enum-")
    tag = [{"key": "sim2real", "value": CHECK}]

    def create(strength: str) -> dict:
        return bc.create_guardrail(
            name=name,
            blockedInputMessaging=_IN_MSG,
            blockedOutputsMessaging=_OUT_MSG,
            contentPolicyConfig=_attack_filter(strength),
            tags=tag,
        )

    code, message = _refusal(ctx, bc, lambda: create(_UNLISTED_STRENGTH))
    expected = (
        "1 validation error detected: Value at "
        "'contentPolicyConfig.filtersConfig.1.member.inputStrength' failed to satisfy constraint: "
        "Member must satisfy enum value set: [HIGH, LOW, MEDIUM, NONE]"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"inputStrength {_UNLISTED_STRENGTH!r} gave {(code, message)!r}"
    )
    assert name not in _names(bc), f"the refused request still created a guardrail named {name!r}"

    created = create("HIGH")
    gid = created["guardrailId"]
    ctx.on_cleanup(lambda: _delete(bc, gid))
    got = _await_ready(bc, gid)
    assert got["status"] == "READY", f"the control guardrail ended {got['status']!r}"
    filters = [
        (f["type"], f["inputStrength"], f["outputStrength"])
        for f in got.get("contentPolicy", {}).get("filters", [])
    ]
    assert filters == [("PROMPT_ATTACK", "HIGH", "NONE")], (
        f"stored content filters were {filters!r}, expected one PROMPT_ATTACK at HIGH/NONE"
    )
    assert name in _names(bc), f"the accepted guardrail {name!r} is missing from ListGuardrails"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
