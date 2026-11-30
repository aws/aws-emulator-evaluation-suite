"""create-recovery-plan-reused-client-token-other-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-recovery-plan-reused-client-token-other-name-rejected"
GROUP = "overly-permissive"
SERVICES = ["drs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result.get('recoveryPlan')!r}")


def _names_present(drs, names: set[str], must_show: str, *, attempts: int = 10) -> set[str]:
    """Which of ``names`` the Region's plans carry, read until ``must_show`` is listed."""
    for attempt in range(attempts):
        seen = set()
        for page in drs.get_paginator("list_recovery_plans").paginate():
            seen.update(p["name"] for p in page["recoveryPlans"] if p["name"] in names)
        if must_show in seen:
            return seen
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    raise AssertionError(f"ListRecoveryPlans never listed the plan named {must_show!r}")


def _create(ctx, drs, **request) -> str:
    plan_arn = drs.create_recovery_plan(tags={"sim2real": CHECK}, **request)["recoveryPlan"][
        "recoveryPlanArn"]
    ctx.on_cleanup(_teardown(lambda: drs.delete_recovery_plan(recoveryPlanArn=plan_arn),
                             "ResourceNotFoundException"))
    return plan_arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "requires:drs-initialized")
def run(ctx) -> None:
    """CreateRecoveryPlan refuses a clientToken already spent on a plan of another name with
    ConflictException and creates nothing; the same name under a fresh token is accepted.
    """
    drs = ctx.client("drs")
    original = ctx.unique_name("sim2real-behav-drs-tok-a-")
    other = ctx.unique_name("sim2real-behav-drs-tok-b-")
    token = ctx.unique_name("reuse-")

    _create(ctx, drs, name=original, clientToken=token)

    def reuse():
        result = drs.create_recovery_plan(name=other, clientToken=token, tags={"sim2real": CHECK})
        leaked = result["recoveryPlan"]["recoveryPlanArn"]
        ctx.on_cleanup(_teardown(lambda: drs.delete_recovery_plan(recoveryPlanArn=leaked),
                                 "ResourceNotFoundException"))
        return result

    got = _refusal(reuse)
    assert got == ("ConflictException",
                   "Idempotency token was already used with different request parameters"), (
        f"reusing a clientToken with another plan name answered {got!r}"
    )

    present = _names_present(drs, {original, other}, original)
    assert present == {original}, (
        f"after the refused create the Region holds plans named {sorted(present)!r}, "
        f"expected only {original!r}"
    )

    fresh_arn = _create(ctx, drs, name=other, clientToken=ctx.unique_name("fresh-"))
    stored = drs.get_recovery_plan(recoveryPlanArn=fresh_arn)["recoveryPlan"]
    assert (stored["name"], stored["status"]) == (other, "ACTIVE"), (
        f"the same name under a fresh token read back as {(stored['name'], stored['status'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
