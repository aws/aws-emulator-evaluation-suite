"""create-recovery-plan-client-token-replay-returns-same-plan."""

from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-recovery-plan-client-token-replay-returns-same-plan"
GROUP = "recovery-plan-idempotency"
SERVICES = ["drs"]


def _drop_plan(drs, plan_arn: str) -> None:
    try:
        drs.delete_recovery_plan(recoveryPlanArn=plan_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _create(ctx, drs, name: str, token: str) -> str:
    """Create (or replay) a plan with ``token``; register a delete for the ARN that comes back."""
    arn = drs.create_recovery_plan(name=name, clientToken=token, tags={"sim2real": CHECK})[
        "recoveryPlan"
    ]["recoveryPlanArn"]
    ctx.on_cleanup(lambda a=arn: _drop_plan(drs, a))
    scope = f"arn:aws:drs:{ctx.region}:{ctx.account}:recovery-plan/"
    shape = re.escape(scope) + "plan-[0-9a-zA-Z]{17,59}"
    assert re.fullmatch(shape, arn), (
        "a created plan's ARN must be a recovery-plan ARN in this account and Region ending in "
        f"a plan- id, got one of length {len(arn)}"
    )
    return arn


def _refused_create(ctx, drs, name: str, token: str) -> tuple[str, str]:
    """Attempt a create expected to fail; a plan it makes anyway is still deleted."""
    try:
        _create(ctx, drs, name, token)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    return "accepted", ""


def _names_prefixed(drs, prefix: str) -> dict[str, list[str]]:
    """Plan ARNs grouped by name, for every listed plan whose name starts with ``prefix``."""
    held: dict[str, list[str]] = {}
    for page in drs.get_paginator("list_recovery_plans").paginate():
        for plan in page["recoveryPlans"]:
            if plan["name"].startswith(prefix):
                held.setdefault(plan["name"], []).append(plan["recoveryPlanArn"])
    return held


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
    "requires:drs-initialized",
)
def run(ctx) -> None:
    """Replaying CreateRecoveryPlan with the same client token and name returns the first plan and
    adds none, while a different token reusing the name is refused, so the token decides the replay.
    """
    drs = ctx.client("drs")
    prefix = ctx.unique_name("sim2real-behav-drs-token-")
    name = f"{prefix}-a"
    token = str(uuid.uuid4())

    first = _create(ctx, drs, name, token)
    replay = _create(ctx, drs, name, token)
    assert replay == first, "a replay with the same client token must return the first plan's ARN"

    refused = _refused_create(ctx, drs, name, str(uuid.uuid4()))
    taken = ("ConflictException", f"A recovery plan with name '{name}' already exists.")
    assert refused == taken, (
        f"a taken name under another client token must be refused as a conflict, got {refused!r}"
    )

    other_name = f"{prefix}-b"
    other = _create(ctx, drs, other_name, str(uuid.uuid4()))
    assert other != first, "a new client token with a new name must create a distinct plan"

    held = _names_prefixed(drs, prefix)
    assert held == {name: [first], other_name: [other]}, (
        f"one plan per name must exist after the replay, listed names {sorted(held)!r} with "
        f"{[len(v) for v in held.values()]!r} plan(s) each"
    )
    fetched = drs.get_recovery_plan(recoveryPlanArn=first)["recoveryPlan"]
    got = fetched["name"]
    assert got == name, f"the replayed plan must read back its name, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
