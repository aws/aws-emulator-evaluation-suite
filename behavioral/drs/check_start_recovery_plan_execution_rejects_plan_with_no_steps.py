"""start-recovery-plan-execution-rejects-plan-with-no-steps."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-recovery-plan-execution-rejects-plan-with-no-steps"
GROUP = "recovery-plan-executions"
SERVICES = ["drs"]

_TERMINAL = ("COMPLETED", "FAILED", "CANCELLED")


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
    """StartRecoveryPlanExecution refuses an ACTIVE plan that has no steps with ValidationException
    and leaves the plan ACTIVE under its name."""
    drs = ctx.client("drs")
    plan_name = ctx.unique_name("sim2real-drs-rpx-empty-")
    plan = drs.create_recovery_plan(name=plan_name, tags={"sim2real": CHECK})["recoveryPlan"]
    plan_arn = plan["recoveryPlanArn"]
    ctx.on_cleanup(lambda arn=plan_arn: _drop_plan(drs, arn))

    before = drs.get_recovery_plan(recoveryPlanArn=plan_arn)["recoveryPlan"]
    assert (before["name"], before["status"]) == (plan_name, "ACTIVE"), (
        f"a new plan must read back ACTIVE under its name, got {before!r}"
    )

    try:
        started = drs.start_recovery_plan_execution(
            recoveryPlanArn=plan_arn, mode="DRILL", tags={"sim2real": CHECK}
        )
    except ClientError as exc:
        err = exc.response["Error"]
        code, message = err.get("Code", ""), err.get("Message", "")
    else:
        arn = started["recoveryPlanExecution"]["recoveryPlanExecutionArn"]
        ctx.on_cleanup(lambda a=arn: _drop_execution(drs, a))
        raise AssertionError(f"starting a plan with no server step was accepted: {started!r}")
    assert (
        code == "ValidationException"
        and message.startswith("Recovery plan '")
        and message.endswith(
            "' has no steps. Add at least one step to the plan before starting an execution."
        )
    ), f"a plan with no steps must be refused for having none, got {(code, message)!r}"

    after = drs.get_recovery_plan(recoveryPlanArn=plan_arn)["recoveryPlan"]
    assert (after["name"], after["status"]) == (plan_name, "ACTIVE"), (
        f"the refused start must leave the plan as it was: before {before!r}, after {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
