"""cancel-plan-execution-marks-waiting-step-canceled."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-plan-execution-marks-waiting-step-canceled"
GROUP = "execution-state"
SERVICES = ["arc-region-switch"]

_TERMINAL = ("completed", "completedWithExceptions", "failed", "canceled", "planExecutionTimedOut")


def _swallow(undo, *gone: str):
    """Cleanup that runs ``undo`` and returns only on the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _wait_for(read, done, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming ``what`` and the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-rsw-cxl-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "arc-region-switch.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    reads = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "arc-region-switch:GetPlan",
                "arc-region-switch:GetPlanExecution",
                "arc-region-switch:ListPlanExecutions",
                "cloudwatch:DescribeAlarms",
            ],
            "Resource": "*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="plan-reads", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(_swallow(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="plan-reads"), "NoSuchEntity"
    ))
    return arn


def _drop_plan(arc, arn: str) -> None:
    """Delete the plan, waiting out the refusal AWS gives while a just-ended execution settles."""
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


def _start(arc, **kwargs) -> dict:
    """StartPlanExecution, retried while a new execution role is still propagating."""
    for attempt in range(8):
        try:
            return arc.start_plan_execution(**kwargs)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "IllegalArgumentException") or attempt == 7:
                raise
        time.sleep(min(2 * 2 ** attempt, 15))
    raise AssertionError("unreachable")


def _region_plan(arc, arn):
    try:
        return arc.get_plan_in_region(arn=arn)["plan"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Canceling an execution that waits on a manual approval ends it canceled, and both the
    waiting step and the step queued behind it read canceled.
    """
    arc = ctx.client("arc-region-switch")
    role_arn = _make_role(ctx)
    standby = ctx.region
    # A plan names two Regions; the second is plan metadata only and is never called.
    primary = "us-east-1" if standby != "us-east-1" else "us-west-2"

    def gate(step: str) -> dict:
        return {
            "name": step,
            "executionBlockType": "ManualApproval",
            "executionBlockConfiguration": {
                "executionApprovalConfig": {"approvalRole": role_arn, "timeoutMinutes": 60}
            },
        }

    plan_name = ctx.unique_name("sim2real-cxl-")[:32].rstrip("-")
    plan_arn = arc.create_plan(
        name=plan_name,
        regions=[primary, standby],
        recoveryApproach="activePassive",
        primaryRegion=primary,
        executionRole=role_arn,
        workflows=[{"workflowTargetAction": "activate", "steps": [gate("FirstGate"), gate("SecondGate")]}],
        tags={"sim2real": CHECK},
    )["plan"]["arn"]
    ctx.on_cleanup(lambda: _drop_plan(arc, plan_arn))
    assert re.fullmatch(
        rf"arn:aws[a-zA-Z-]*:arc-region-switch::{ctx.account}:plan/{re.escape(plan_name)}:[a-z0-9]{{6}}",
        plan_arn,
    ), "CreatePlan should return the ARN of the named plan in this account"

    _wait_for(lambda: _region_plan(arc, plan_arn), lambda p: p is not None, 90,
              "the plan visible in its standby Region")

    execution_id = _start(arc, planArn=plan_arn, targetRegion=standby, action="activate")["executionId"]

    def read():
        return arc.get_plan_execution(planArn=plan_arn, executionId=execution_id)

    def settle() -> None:
        if read()["executionState"] not in _TERMINAL:
            arc.cancel_plan_execution(planArn=plan_arn, executionId=execution_id)
        _wait_for(read, lambda r: r["executionState"] in _TERMINAL, 120, "a terminal execution")

    ctx.on_cleanup(settle)
    assert re.fullmatch(r"[a-z]{2}(-[a-z]+)+-[0-9]+/[0-9a-fA-F]{16}", execution_id), (
        f"the executionId should be a Region, a slash and 16 hex digits; got {len(execution_id)} chars"
    )

    waiting = _wait_for(read, lambda r: r["executionState"] == "pendingManualApproval", 120,
                        "the execution waiting on its first approval")
    first = {s["name"]: s["status"] for s in waiting["stepStates"]}.get("FirstGate")
    assert first == "pendingApproval", f"FirstGate should await approval, read {waiting['stepStates']!r}"

    arc.cancel_plan_execution(planArn=plan_arn, executionId=execution_id, comment="operator stop")

    final = _wait_for(read, lambda r: r["executionState"] in _TERMINAL, 120, "a terminal execution")
    assert final["executionState"] == "canceled", (
        f"a canceled execution should read canceled, read {final['executionState']!r}"
    )
    steps = {s["name"]: s["status"] for s in final["stepStates"]}
    assert steps == {"FirstGate": "canceled", "SecondGate": "canceled"}, (
        "the waiting step and the step queued behind it should both read canceled, "
        f"step states were {steps!r}"
    )

    listed = set()
    for page in arc.get_paginator("list_plan_executions").paginate(planArn=plan_arn, state="canceled"):
        listed.update(item["executionId"] for item in page["items"])
    assert execution_id in listed, (
        f"ListPlanExecutions filtered to canceled should list the execution; it listed {len(listed)} other(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
