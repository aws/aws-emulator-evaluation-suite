"""start-plan-execution-unknown-plan-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

_EXEC_ID = re.compile(r"[a-z]{2}(-[a-z]+)+-[0-9]+/[0-9a-fA-F]{16}")
_ARN = r"arn:aws[a-zA-Z-]*:arc-region-switch::{account}:plan/{name}:[a-z0-9]{{6}}"

CHECK = "start-plan-execution-unknown-plan-rejected"
GROUP = "lifecycle"
SERVICES = ["arc-region-switch"]

_STOPPED = ("completed", "completedWithExceptions", "failed", "canceled", "planExecutionTimedOut")


def _quiet_if_gone(fn, *gone: str):
    """Cleanup calling ``fn``; returns on the resource's own not-found codes, raises on the rest."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _await(read, ok, budget_s: float, goal: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{goal} not seen in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _rejection(fn) -> tuple[str, str]:
    """``(code, message)`` of the call's refusal; raises when the call is accepted."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {result!r}")


def _service_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-rsw-ghost-")[:64]
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "arc-region-switch.amazonaws.com"}}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quiet_if_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="ghost-reads",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
                "arc-region-switch:GetPlan", "arc-region-switch:GetPlanExecution",
                "arc-region-switch:ListPlanExecutions", "cloudwatch:DescribeAlarms"]}],
        }),
    )
    ctx.on_cleanup(_quiet_if_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="ghost-reads"), "NoSuchEntity"))
    return arn


def _retire_plan(arc, arn: str) -> None:
    """DeletePlan, backing off while the plan's ended execution still reads as active."""
    for attempt in range(10):
        try:
            arc.delete_plan(arn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "IllegalStateException" or attempt == 9:
                raise
        time.sleep(min(2 * 2 ** attempt, 20))


def _kick_off(arc, **kwargs) -> dict:
    """StartPlanExecution, retried with backoff while the execution role propagates."""
    for attempt in range(8):
        try:
            return arc.start_plan_execution(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in (
                "AccessDeniedException", "IllegalArgumentException"
            ) or attempt == 7:
                raise
        time.sleep(min(2 * 2 ** attempt, 15))
    raise AssertionError("unreachable")


def _regional(arc, arn):
    try:
        return arc.get_plan_in_region(arn=arn)["plan"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartPlanExecution for a plan ARN no plan ever had is refused as not found, while the same
    request for a live plan beside it starts an execution.
    """
    arc = ctx.client("arc-region-switch")
    role_arn = _service_role(ctx)
    target = ctx.region
    # A plan names two Regions; the second is plan metadata only and is never called.
    primary = "us-east-1" if target != "us-east-1" else "us-west-2"
    live_name = ctx.unique_name("sim2real-live-")[:32].rstrip("-")
    live_arn = arc.create_plan(
        name=live_name,
        regions=[primary, target],
        recoveryApproach="activePassive",
        primaryRegion=primary,
        executionRole=role_arn,
        workflows=[{
            "workflowTargetAction": "activate",
            "steps": [{
                "name": "Await",
                "executionBlockType": "ManualApproval",
                "executionBlockConfiguration": {
                    "executionApprovalConfig": {"approvalRole": role_arn, "timeoutMinutes": 60}
                },
            }],
        }],
        tags={"sim2real": CHECK},
    )["plan"]["arn"]
    ctx.on_cleanup(lambda: _retire_plan(arc, live_arn))
    assert re.fullmatch(_ARN.format(account=ctx.account, name=re.escape(live_name)), live_arn), (
        "CreatePlan should return the ARN of the named plan in this account"
    )
    _await(lambda: _regional(arc, live_arn), lambda p: p is not None, 90, "the live plan in its Region")

    ghost_name = ctx.unique_name("sim2real-ghost-")[:32].rstrip("-")
    ghost_arn = f"{live_arn.rsplit('plan/', 1)[0]}plan/{ghost_name}:{live_arn[-6:]}"
    got = _rejection(lambda: arc.start_plan_execution(
        planArn=ghost_arn, targetRegion=target, action="activate"))
    # The ARN in the message is graded by its shape, the rest of the message exactly.
    any_arn = _ARN.format(account=ctx.account, name=r"[a-zA-Z0-9-]+")
    shaped = (got[0], re.sub(any_arn, "<plan-arn>", got[1]))
    assert shaped == ("ResourceNotFoundException", "Plan not found for ARN: <plan-arn>"), (
        f"starting an execution of a plan that never existed gave {shaped!r}"
    )

    started = _kick_off(arc, planArn=live_arn, targetRegion=target, action="activate")
    run_id = started["executionId"]
    assert started["plan"] == live_arn, "StartPlanExecution should name the live plan it started"

    def phase() -> str:
        return arc.get_plan_execution(planArn=live_arn, executionId=run_id)["executionState"]

    def halt() -> None:
        if phase() not in _STOPPED:
            arc.cancel_plan_execution(planArn=live_arn, executionId=run_id)
        _await(phase, lambda s: s in _STOPPED, 120, "the live execution to end")

    ctx.on_cleanup(halt)
    assert _EXEC_ID.fullmatch(run_id), (
        f"the executionId should be a Region, a slash and 16 hex digits; got {len(run_id)} chars"
    )
    waiting = _await(phase, lambda s: s in _STOPPED or s == "pendingManualApproval", 120,
                     "the live execution to wait on its approval")
    assert waiting == "pendingManualApproval", (
        f"the live plan's execution should wait on its approval step, read {waiting!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
