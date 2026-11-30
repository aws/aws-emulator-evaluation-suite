"""create-recovery-plan-duplicate-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-recovery-plan-duplicate-name-rejected"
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
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _arns_named(drs, name: str, *, attempts: int = 10) -> list[str]:
    """ARNs of the plans named ``name`` across all pages, read until at least one is listed."""
    for attempt in range(attempts):
        arns = []
        for page in drs.get_paginator("list_recovery_plans").paginate():
            arns.extend(p["recoveryPlanArn"] for p in page["recoveryPlans"] if p["name"] == name)
        if arns:
            return arns
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    raise AssertionError(f"ListRecoveryPlans never listed the plan named {name!r}")


def _create(ctx, drs, name: str) -> str:
    plan_arn = drs.create_recovery_plan(name=name, tags={"sim2real": CHECK})["recoveryPlan"][
        "recoveryPlanArn"]
    ctx.on_cleanup(_teardown(lambda: drs.delete_recovery_plan(recoveryPlanArn=plan_arn),
                             "ResourceNotFoundException"))
    return plan_arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "requires:drs-initialized")
def run(ctx) -> None:
    """A recovery plan name is unique in the Region: a second CreateRecoveryPlan with a live plan's
    name is refused with ConflictException, and once that plan is deleted the name is free again.
    """
    drs = ctx.client("drs")
    name = ctx.unique_name("sim2real-behav-drs-dup-")

    first_arn = _create(ctx, drs, name)

    def again():
        result = drs.create_recovery_plan(name=name, tags={"sim2real": CHECK})
        leaked = result["recoveryPlan"]["recoveryPlanArn"]
        ctx.on_cleanup(_teardown(lambda: drs.delete_recovery_plan(recoveryPlanArn=leaked),
                                 "ResourceNotFoundException"))
        return result["recoveryPlan"]["name"]

    code, message = _refusal(again)
    assert code == "ConflictException", f"a second plan with a live plan's name answered {code!r}"
    assert message.startswith("A recovery plan with name '") and message.endswith(
        "' already exists."), f"the duplicate-name refusal read {message!r}"
    assert _arns_named(drs, name) == [first_arn], (
        f"ListRecoveryPlans must hold only the first plan named {name!r} after the refusal"
    )

    drs.delete_recovery_plan(recoveryPlanArn=first_arn)
    gone_code, gone_message = _refusal(lambda: drs.get_recovery_plan(recoveryPlanArn=first_arn))
    assert gone_code == "ResourceNotFoundException", f"reading the deleted plan answered {gone_code!r}"
    assert gone_message.startswith("Recovery plan '") and gone_message.endswith("' not found."), (
        f"the deleted-plan refusal read {gone_message!r}"
    )

    second_arn = _create(ctx, drs, name)
    assert second_arn != first_arn, "the plan created after the delete reused the deleted plan's ARN"
    stored = drs.get_recovery_plan(recoveryPlanArn=second_arn)["recoveryPlan"]
    assert (stored["name"], stored["status"]) == (name, "ACTIVE"), (
        f"the plan re-created under the freed name read back as {(stored['name'], stored['status'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
