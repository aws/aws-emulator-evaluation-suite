"""start-recovery-plan-execution-on-deleted-plan-returns-not-found."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-recovery-plan-execution-on-deleted-plan-returns-not-found"
GROUP = "recovery-plan-executions"
SERVICES = ["drs"]

_TERMINAL = ("COMPLETED", "FAILED", "CANCELLED")
_NO_STEPS = "' has no steps. Add at least one step to the plan before starting an execution."


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"a call on a deleted recovery plan was accepted: {answer!r}")


def _drop_plan(drs, plan_arn: str) -> None:
    try:
        drs.delete_recovery_plan(recoveryPlanArn=plan_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_execution(drs, execution_arn: str) -> None:
    """Wait for an execution to stop, then delete its record."""
    deadline = time.monotonic() + 45
    while True:
        try:
            got = drs.get_recovery_plan_execution(recoveryPlanExecutionArn=execution_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if got["recoveryPlanExecution"]["status"] in _TERMINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"execution never reached a terminal status: {got!r}")
        time.sleep(2)
    drs.delete_recovery_plan_execution(recoveryPlanExecutionArn=execution_arn)


@tags(
    "requires:drs-initialized",
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """Once a recovery plan is deleted, GetRecoveryPlan and StartRecoveryPlanExecution on its ARN
    both answer ResourceNotFoundException, and the not-found wins over the plan having no steps.
    """
    drs = ctx.client("drs")
    plan_name = ctx.unique_name("sim2real-drs-rpx-gone-")
    plan = drs.create_recovery_plan(name=plan_name, tags={"sim2real": CHECK})["recoveryPlan"]
    plan_arn = plan["recoveryPlanArn"]
    ctx.on_cleanup(lambda arn=plan_arn: _drop_plan(drs, arn))

    live = drs.get_recovery_plan(recoveryPlanArn=plan_arn)["recoveryPlan"]
    assert (live["name"], live["status"]) == (plan_name, "ACTIVE"), (
        f"the new plan must read back ACTIVE under its name, got {live!r}"
    )
    code, message = _refused(lambda: _start(ctx, drs, plan_arn))
    assert (
        code == "ValidationException"
        and message.startswith("Recovery plan '")
        and message.endswith(_NO_STEPS)
    ), f"while the plan exists its empty step list must refuse the start, got {(code, message)!r}"

    _poll_listed(drs, plan_arn, want=True)

    deleted = drs.delete_recovery_plan(recoveryPlanArn=plan_arn)
    assert deleted["recoveryPlanArn"] == plan_arn, (
        f"DeleteRecoveryPlan must echo the deleted plan's ARN, got {deleted!r}"
    )

    for label, call in (
        ("GetRecoveryPlan", lambda: drs.get_recovery_plan(recoveryPlanArn=plan_arn)),
        ("StartRecoveryPlanExecution", lambda: _start(ctx, drs, plan_arn)),
    ):
        code, message = _refused(call)
        assert (
            code == "ResourceNotFoundException"
            and message.startswith("Recovery plan '")
            and message.endswith("' not found.")
        ), f"{label} on the deleted plan must answer not-found, got {(code, message)!r}"

    _poll_listed(drs, plan_arn, want=False)


def _poll_listed(drs, plan_arn: str, want: bool, budget_s: float = 60) -> None:
    """Poll ListRecoveryPlans until the plan's presence matches ``want``; raise when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        arns = set()
        for page in drs.get_paginator("list_recovery_plans").paginate():
            arns.update(p["recoveryPlanArn"] for p in page["recoveryPlans"])
        if (plan_arn in arns) == want:
            return
        if time.monotonic() > deadline:
            state = "never listed" if want else "still listed"
            raise AssertionError(f"the plan was {state} after {budget_s} s")
        time.sleep(2)


def _start(ctx, drs, plan_arn: str):
    """Start a DRILL execution; an accepted start registers its own cleanup before returning."""
    started = drs.start_recovery_plan_execution(
        recoveryPlanArn=plan_arn, mode="DRILL", tags={"sim2real": CHECK}
    )
    arn = started["recoveryPlanExecution"]["recoveryPlanExecutionArn"]
    ctx.on_cleanup(lambda a=arn: _drop_execution(drs, a))
    return started


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
