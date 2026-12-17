"""create-guardrail-prompt-attack-without-input-strength-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-guardrail-prompt-attack-without-input-strength-rejected"
GROUP = "guardrails"
SERVICES = ["bedrock"]

_BLOCKED_PROMPT = "That prompt cannot be processed."
_BLOCKED_ANSWER = "That answer cannot be shown."


def _gone_or_raise(bc, gid: str) -> None:
    try:
        bc.delete_guardrail(guardrailIdentifier=gid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _listed(bc, name: str) -> bool:
    token = None
    while True:
        kw = {"maxResults": 100}
        if token:
            kw["nextToken"] = token
        page = bc.list_guardrails(**kw)
        if any(g["name"] == name for g in page.get("guardrails", [])):
            return True
        token = page.get("nextToken")
        if not token:
            return False


def _settled(bc, gid: str, budget_s: float = 180.0) -> dict:
    """GetGuardrail once the guardrail leaves CREATING."""
    deadline = time.monotonic() + budget_s
    while True:
        got = bc.get_guardrail(guardrailIdentifier=gid)
        if got["status"] != "CREATING":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"guardrail still CREATING after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A PROMPT_ATTACK content filter sent with no inputStrength is refused with ValidationException
    and creates nothing; adding inputStrength LOW to the same filter makes the create succeed.
    """
    # The SDK would refuse the request before sending it; the claim is about the service's answer.
    raw = ctx.client("bedrock", config=Config(parameter_validation=False))
    bc = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-pa-noin-")

    def create(attack_filter: dict) -> dict:
        return raw.create_guardrail(
            name=name,
            blockedInputMessaging=_BLOCKED_PROMPT,
            blockedOutputsMessaging=_BLOCKED_ANSWER,
            contentPolicyConfig={"filtersConfig": [attack_filter]},
            tags=[{"key": "sim2real", "value": CHECK}],
        )

    try:
        accepted = create({"type": "PROMPT_ATTACK", "outputStrength": "NONE"})
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda gid=accepted["guardrailId"]: _gone_or_raise(bc, gid))
        raise AssertionError(f"a PROMPT_ATTACK filter without inputStrength was accepted: {accepted!r}")
    member = "contentPolicyConfig.filtersConfig.1.member.inputStrength"
    expected = (
        f"1 validation error detected: Value at '{member}' failed to satisfy constraint: "
        "Member must not be null"
    )
    assert got == ("ValidationException", expected), f"omitting inputStrength gave {got!r}"
    assert not _listed(bc, name), f"the refused create still left a guardrail named {name!r}"

    made = create({"type": "PROMPT_ATTACK", "inputStrength": "LOW", "outputStrength": "NONE"})
    gid = made["guardrailId"]
    ctx.on_cleanup(lambda: _gone_or_raise(bc, gid))
    stored = _settled(bc, gid)
    assert stored["status"] == "READY", f"the corrected guardrail ended {stored['status']!r}"
    pairs = [(f["type"], f["inputStrength"]) for f in stored["contentPolicy"]["filters"]]
    assert pairs == [("PROMPT_ATTACK", "LOW")], f"stored filters were {pairs!r}"
    assert _listed(bc, name), f"the accepted guardrail {name!r} is not listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
