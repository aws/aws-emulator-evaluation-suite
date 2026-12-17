"""create-guardrail-prompt-attack-output-strength-above-none-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-guardrail-prompt-attack-output-strength-above-none-rejected"
GROUP = "guardrails"
SERVICES = ["bedrock"]


def _drop(bc, gid: str) -> None:
    try:
        bc.delete_guardrail(guardrailIdentifier=gid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _visible(bc, name: str) -> bool:
    for page in bc.get_paginator("list_guardrails").paginate():
        if any(g["name"] == name for g in page.get("guardrails", [])):
            return True
    return False


def _wait_settled(bc, gid: str, budget_s: float = 180.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        view = bc.get_guardrail(guardrailIdentifier=gid)
        if view["status"] in ("READY", "FAILED"):
            return view
        if time.monotonic() > deadline:
            raise AssertionError(f"guardrail status still {view['status']!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The prompt attack filter applies to prompts only: an outputStrength of LOW, MEDIUM or HIGH
    on a PROMPT_ATTACK filter is refused with ValidationException, and NONE beside it is accepted.
    """
    bc = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-pa-out-")

    def create(output_strength: str) -> dict:
        return bc.create_guardrail(
            name=name,
            blockedInputMessaging="Prompt refused here.",
            blockedOutputsMessaging="Reply refused here.",
            contentPolicyConfig={
                "filtersConfig": [
                    {
                        "type": "PROMPT_ATTACK",
                        "inputStrength": "MEDIUM",
                        "outputStrength": output_strength,
                    }
                ]
            },
            tags=[{"key": "sim2real", "value": CHECK}],
        )

    for strength in ("LOW", "MEDIUM", "HIGH"):
        try:
            wrongly = create(strength)
        except ClientError as exc:
            answer = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        else:
            ctx.on_cleanup(lambda gid=wrongly["guardrailId"]: _drop(bc, gid))
            raise AssertionError(
                f"outputStrength {strength} on PROMPT_ATTACK was accepted: {wrongly!r}"
            )
        assert answer == (
            "ValidationException",
            "PROMPT ATTACK content filter strength for response must be NONE.",
        ), (
            f"outputStrength {strength} on PROMPT_ATTACK gave {answer!r}"
        )
    assert not _visible(bc, name), f"a refused create still produced guardrail {name!r}"

    ok = create("NONE")
    gid = ok["guardrailId"]
    ctx.on_cleanup(lambda: _drop(bc, gid))
    view = _wait_settled(bc, gid)
    assert view["status"] == "READY", f"the NONE control ended {view['status']!r}"
    strengths = [(f["type"], f["inputStrength"], f["outputStrength"])
                 for f in view["contentPolicy"]["filters"]]
    assert strengths == [("PROMPT_ATTACK", "MEDIUM", "NONE")], f"stored filters were {strengths!r}"
    assert _visible(bc, name), f"the accepted guardrail {name!r} is not listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
