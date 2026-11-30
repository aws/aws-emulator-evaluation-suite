"""cancel-plan-execution-unknown-execution-id-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-plan-execution-unknown-execution-id-rejected"
GROUP = "execution-state"
SERVICES = ["arc-region-switch"]

_EXEC_ID = re.compile(r"[a-z]{2}(-[a-z]+)+-[0-9]+/[0-9a-fA-F]{16}")
_ENDED = ("completed", "completedWithExceptions", "failed", "canceled", "planExecutionTimedOut")


def _guarded(undo, *gone: str):
    """Cleanup running ``undo``; only the resource's own not-found codes count as already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _until(read, ok, budget_s: float, label: str):
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last read {seen!r}")
        time.sleep(2)


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the refused ``call``; raises if the call succeeds."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-rsw-unk-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "arc-region-switch.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["arc-region-switch:GetPlan", "arc-region-switch:GetPlanExecution",
                       "arc-region-switch:ListPlanExecutions", "cloudwatch:DescribeAlarms"],
            "Resource": "*",
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="execution-reads", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_guarded(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="execution-reads"), "NoSuchEntity"
    ))
    return arn


def _remove_plan(arc, arn: str) -> None:
    """DeletePlan, backing off while AWS still reports the ended execution as active."""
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


def _launch(arc, **kwargs) -> dict:
    """StartPlanExecution, retried with backoff while the new role propagates."""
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


def _seen_in_region(arc, arn):
    try:
        return arc.get_plan_in_region(arn=arn)["plan"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CancelPlanExecution naming an execution the plan never ran is refused as not found and leaves
    the plan's real, waiting execution untouched; canceling the real one then succeeds.
    """
    arc = ctx.client("arc-region-switch")
    role_arn = _execution_role(ctx)
    target = ctx.region
    # A plan names two Regions; the second is plan metadata only and is never called.
    home = "us-east-1" if target != "us-east-1" else "us-west-2"
    plan_name = ctx.unique_name("sim2real-unk-")[:32].rstrip("-")
    plan_arn = arc.create_plan(
        name=plan_name,
        regions=[home, target],
        recoveryApproach="activePassive",
        primaryRegion=home,
        executionRole=role_arn,
        workflows=[{
            "workflowTargetAction": "activate",
            "steps": [{
                "name": "Hold",
                "executionBlockType": "ManualApproval",
                "executionBlockConfiguration": {
                    "executionApprovalConfig": {"approvalRole": role_arn, "timeoutMinutes": 60}
                },
            }],
        }],
        tags={"sim2real": CHECK},
    )["plan"]["arn"]
    ctx.on_cleanup(lambda: _remove_plan(arc, plan_arn))
    arn_shape = (rf"arn:aws[a-zA-Z-]*:arc-region-switch::{ctx.account}:plan/"
                 rf"{re.escape(plan_name)}:[a-z0-9]{{6}}")
    assert re.fullmatch(arn_shape, plan_arn), "CreatePlan returned a plan ARN of the wrong shape"
    _until(lambda: _seen_in_region(arc, plan_arn), lambda p: p is not None, 90,
           "plan readable in the target Region")

    real_id = _launch(arc, planArn=plan_arn, targetRegion=target, action="activate")["executionId"]

    def state() -> str:
        return arc.get_plan_execution(planArn=plan_arn, executionId=real_id)["executionState"]

    def stop() -> None:
        if state() not in _ENDED:
            arc.cancel_plan_execution(planArn=plan_arn, executionId=real_id)
        _until(state, lambda s: s in _ENDED, 120, "execution ended")

    ctx.on_cleanup(stop)
    assert _EXEC_ID.fullmatch(real_id), (
        f"StartPlanExecution returned an executionId of the wrong shape ({len(real_id)} chars)"
    )
    _until(state, lambda s: s == "pendingManualApproval", 120, "execution waiting for approval")

    # Same length and alphabet as the real id, differing only in its last character.
    ghost_id = real_id[:-1] + ("1" if real_id[-1] == "0" else "0")
    got = _refusal(lambda: arc.cancel_plan_execution(planArn=plan_arn, executionId=ghost_id))
    # The id in the message is graded by its shape, the rest of the message exactly.
    shaped = (got[0], _EXEC_ID.sub("<execution-id>", got[1]))
    assert shaped == ("ResourceNotFoundException", "Execution not found: <execution-id>"), (
        f"canceling an execution id the plan never ran gave {shaped!r}"
    )

    assert state() == "pendingManualApproval", (
        f"the refused cancel must leave the real execution waiting, it reads {state()!r}"
    )
    ids = set()
    for page in arc.get_paginator("list_plan_executions").paginate(planArn=plan_arn):
        ids.update(item["executionId"] for item in page["items"])
    assert ids == {real_id}, f"the plan should hold only its one real execution, listed {len(ids)} id(s)"

    arc.cancel_plan_execution(planArn=plan_arn, executionId=real_id)
    ended = _until(state, lambda s: s in _ENDED, 120, "execution ended")
    assert ended == "canceled", f"canceling the real execution should end it canceled, read {ended!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
