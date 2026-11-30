"""start-execution-on-deleted-recovery-plan-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-on-deleted-recovery-plan-rejected"
GROUP = "recovery-plan-execution"
SERVICES = ["drs"]

_NO_STEPS = (
    "Recovery plan '{}' has no steps. "
    "Add at least one step to the plan before starting an execution."
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _executions_of(drs, plan_arn: str, *, scoped: bool) -> list[dict]:
    """Execution summaries for ``plan_arn``: filtered by the service, or from the full list."""
    kwargs = {"recoveryPlanArn": plan_arn} if scoped else {}
    pages = drs.get_paginator("list_recovery_plan_executions").paginate(**kwargs)
    found = [e for page in pages for e in page["recoveryPlanExecutions"]]
    return found if scoped else [e for e in found if e.get("recoveryPlanArn") == plan_arn]


def _start_drill(drs, plan_arn: str) -> dict:
    return drs.start_recovery_plan_execution(recoveryPlanArn=plan_arn, mode="DRILL")


def _drop_plan(drs, plan_arn: str) -> None:
    try:
        drs.delete_recovery_plan(recoveryPlanArn=plan_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _await_gone(drs, plan_arn: str, budget_s: float) -> tuple[str, str]:
    """Poll GetRecoveryPlan until it answers not-found; return that refusal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            drs.get_recovery_plan(recoveryPlanArn=plan_arn)
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Code") == "ResourceNotFoundException":
                return err["Code"], err.get("Message", "")
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted recovery plan was still readable after {budget_s}s")
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "requires:drs-initialized",
)
def run(ctx) -> None:
    """A recovery plan with no steps refuses execution as a validation error naming it; once it is
    deleted, starting it and listing its executions are refused as not-found, and none is recorded.
    """
    drs = ctx.client("drs")
    name = ctx.unique_name("sim2real-behav-drs-delplan-")

    plan_arn = drs.create_recovery_plan(name=name, tags={"sim2real": CHECK})["recoveryPlan"][
        "recoveryPlanArn"
    ]
    ctx.on_cleanup(lambda arn=plan_arn: _drop_plan(drs, arn))
    plan_id = plan_arn.rsplit("/", 1)[-1]
    assert plan_id.startswith("plan-"), f"recovery plan ARN ends in {plan_id!r}, not a plan- id"

    live = _refusal(lambda: _start_drill(drs, plan_arn))
    assert live == ("ValidationException", _NO_STEPS.format(plan_id)), (
        f"starting a live plan with no steps must be refused as invalid, naming it; got {live!r}"
    )
    before = _executions_of(drs, plan_arn, scoped=True)
    assert before == [], f"a refused start must record no execution of the plan, listed {before!r}"

    drs.delete_recovery_plan(recoveryPlanArn=plan_arn)
    gone = _await_gone(drs, plan_arn, budget_s=min(60.0, ctx.time_left() / 2))
    assert gone == ("ResourceNotFoundException", f"Recovery plan '{plan_id}' not found."), (
        f"reading the deleted plan must answer not-found naming it, got {gone!r}"
    )

    dead = _refusal(lambda: _start_drill(drs, plan_arn))
    assert dead == ("ResourceNotFoundException", f"Recovery plan '{plan_id}' not found."), (
        f"starting the deleted plan must be refused as not-found naming it, got {dead!r}"
    )

    listed = _refusal(lambda: _executions_of(drs, plan_arn, scoped=True))
    assert listed == ("ResourceNotFoundException", f"Recovery plan '{plan_id}' not found."), (
        f"listing executions of the deleted plan must be refused as not-found, got {listed!r}"
    )
    after = _executions_of(drs, plan_arn, scoped=False)
    assert after == [], f"no execution of the deleted plan may be listed, got {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
