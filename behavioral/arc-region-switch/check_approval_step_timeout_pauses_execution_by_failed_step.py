"""approval-step-timeout-pauses-execution-by-failed-step."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "approval-step-timeout-pauses-execution-by-failed-step"
GROUP = "execution-lifecycle"
SERVICES = ["arc-region-switch"]

_TERMINAL = ("completed", "completedWithExceptions", "canceled", "failed")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, budget_s, what):
    """Re-read every 2 s until ``done(result)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {got!r}")
        time.sleep(2)


def _budget(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 45.0))


def _make_plan_role(ctx):
    """A plan execution role the Region switch service principal may assume."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ars-role-")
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
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _delete_plan_when_idle(arc, arn):
    """DeletePlan refuses while an execution is active, so retry it with backoff."""
    delay = 2.0
    for attempt in range(8):
        try:
            arc.delete_plan(arn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "IllegalStateException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _end_execution(arc, arn, execution_id):
    """Cancel the execution unless it already ended, then wait for a terminal state."""
    state = arc.get_plan_execution(planArn=arn, executionId=execution_id)["executionState"]
    if state not in _TERMINAL:
        arc.cancel_plan_execution(planArn=arn, executionId=execution_id)
    _wait_for(
        lambda: arc.get_plan_execution(planArn=arn, executionId=execution_id)["executionState"],
        lambda s: s in _TERMINAL, 40, "a terminal execution state",
    )


def _start(arc, **kwargs):
    """StartPlanExecution, retried while a plan just created is not yet visible in the Region."""
    delay = 2.0
    for attempt in range(8):
        try:
            return arc.start_plan_execution(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _all_executions(arc, arn, state):
    ids = []
    for page in arc.get_paginator("list_plan_executions").paginate(planArn=arn, state=state):
        ids.extend(item["executionId"] for item in page["items"])
    return ids


def _all_events(arc, arn, execution_id):
    events = []
    for page in arc.get_paginator("list_plan_execution_events").paginate(
        planArn=arn, executionId=execution_id
    ):
        events.extend(page["items"])
    return events


# timing:real-time — workflow: 60 s https://docs.aws.amazon.com/r53recovery/latest/dg/plan-execution-lifecycle-rs.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")


def run(ctx) -> None:
    """An approval step nobody approves fails at its one-minute step timeout: the step reads failed,
    the execution pausedByFailedStep with stepFailed and stepPausedByError events, and it is still
    open to the operator until it is canceled."""
    arc = ctx.client("arc-region-switch")
    role_arn = _make_plan_role(ctx)
    # A plan names two Regions; the other one is plan metadata only and is never called.
    other_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    step = "AwaitSignOff"
    plan_arn = arc.create_plan(
        name=ctx.unique_name("sim2real-ars-")[:32].rstrip("-"),
        regions=[other_region, ctx.region],
        recoveryApproach="activePassive",
        primaryRegion=other_region,
        executionRole=role_arn,
        workflows=[{
            "workflowTargetAction": "activate",
            "steps": [{
                "name": step,
                "executionBlockType": "ManualApproval",
                "executionBlockConfiguration": {
                    "executionApprovalConfig": {"approvalRole": role_arn, "timeoutMinutes": 1}
                },
            }],
        }],
        tags={"sim2real": CHECK},
    )["plan"]["arn"]
    ctx.on_cleanup(lambda arn=plan_arn: _delete_plan_when_idle(arc, arn))

    started = time.monotonic()
    execution_id = _start(arc, planArn=plan_arn, targetRegion=ctx.region, action="activate")[
        "executionId"
    ]
    ctx.on_cleanup(lambda eid=execution_id: _end_execution(arc, plan_arn, eid))

    paused = _wait_for(
        lambda: arc.get_plan_execution(planArn=plan_arn, executionId=execution_id),
        lambda r: r["executionState"] not in ("pending", "inProgress", "pendingManualApproval"),
        _budget(ctx, 240), "the end of the approval step's timeout",
    )
    elapsed = time.monotonic() - started
    # elapsed-bound: the step's documented one-minute timeoutMinutes must run out before it fails
    assert elapsed >= 55, (
        f"the approval step failed {elapsed:.0f}s after the start, before its one-minute timeout"
    )
    assert paused["executionState"] == "pausedByFailedStep", (
        f"an approval step past its step timeout left the execution in "
        f"{paused['executionState']!r}, expected 'pausedByFailedStep'"
    )
    states = {s["name"]: s["status"] for s in paused["stepStates"]}
    assert states == {step: "failed"}, f"step states were {states!r}, expected {{{step!r}: 'failed'}}"
    assert "endTime" not in paused, (
        f"a paused execution is not terminal, yet it reports an endTime {paused.get('endTime')!r}"
    )

    types = [e["type"] for e in _all_events(arc, plan_arn, execution_id)]
    for wanted in ("stepFailed", "stepPausedByError"):
        assert wanted in types, f"{wanted!r} missing from the execution's event types {types!r}"
    assert "executionSucceeded" not in types, f"a paused execution logged success: {types!r}"

    paused_ids = _all_executions(arc, plan_arn, "pausedByFailedStep")
    assert execution_id in paused_ids, (
        f"ListPlanExecutions(state=pausedByFailedStep) gave {len(paused_ids)} id(s), "
        f"not including the paused execution"
    )
    waiting_ids = _all_executions(arc, plan_arn, "pendingManualApproval")
    assert execution_id not in waiting_ids, (
        "ListPlanExecutions(state=pendingManualApproval) still lists the timed-out execution"
    )

    arc.cancel_plan_execution(planArn=plan_arn, executionId=execution_id)
    final = _wait_for(
        lambda: arc.get_plan_execution(planArn=plan_arn, executionId=execution_id),
        lambda r: r["executionState"] in _TERMINAL,
        _budget(ctx, 60), "a terminal state after CancelPlanExecution",
    )
    assert final["executionState"] == "canceled", (
        f"canceling a paused execution ended it as {final['executionState']!r}, expected 'canceled'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
