"""get-plan-execution-unknown-execution-id-not-found."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-plan-execution-unknown-execution-id-not-found"
GROUP = "execution-lifecycle"
SERVICES = ["arc-region-switch"]

_TERMINAL = ("completed", "completedWithExceptions", "canceled", "failed")


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")


def run(ctx) -> None:
    """GetPlanExecution answers ResourceNotFoundException for an execution id the plan never ran,
    while the plan's real execution, read the same way, is returned."""
    arc = ctx.client("arc-region-switch")
    role_arn = _make_plan_role(ctx)
    # A plan names two Regions; the other one is plan metadata only and is never called.
    other_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    plan_arn = arc.create_plan(
        name=ctx.unique_name("sim2real-ars-")[:32].rstrip("-"),
        regions=[other_region, ctx.region],
        recoveryApproach="activePassive",
        primaryRegion=other_region,
        executionRole=role_arn,
        workflows=[{
            "workflowTargetAction": "activate",
            "steps": [{
                "name": "HoldForReview",
                "executionBlockType": "ManualApproval",
                "executionBlockConfiguration": {
                    "executionApprovalConfig": {"approvalRole": role_arn, "timeoutMinutes": 60}
                },
            }],
        }],
        tags={"sim2real": CHECK},
    )["plan"]["arn"]
    ctx.on_cleanup(lambda arn=plan_arn: _delete_plan_when_idle(arc, arn))

    execution_id = _start(arc, planArn=plan_arn, targetRegion=ctx.region, action="activate")[
        "executionId"
    ]
    ctx.on_cleanup(lambda eid=execution_id: _end_execution(arc, plan_arn, eid))

    real = _wait_for(
        lambda: arc.get_plan_execution(planArn=plan_arn, executionId=execution_id),
        lambda r: r["executionState"] == "pendingManualApproval",
        _budget(ctx, 120), "the approval wait of the real execution",
    )
    assert real["executionId"] == execution_id and real["planArn"] == plan_arn, (
        "GetPlanExecution of the started execution answered for another execution or plan"
    )

    # An execution id is "<region>/<16 hex>"; the refusal names only its hex part.
    region_part, _, hex_part = execution_id.rpartition("/")
    never_ran = hex_part[:8] + "00000000"
    assert never_ran != hex_part, "the unknown id must differ from the real one"
    unknown = f"{region_part}/{never_ran}"
    got = _refusal(lambda: arc.get_plan_execution(planArn=plan_arn, executionId=unknown))
    assert got == ("ResourceNotFoundException", f"Execution not found for execution: {never_ran}"), (
        f"GetPlanExecution of an id the plan never ran answered {got!r}"
    )

    ids = _all_executions(arc, plan_arn, "pendingManualApproval")
    assert ids == [execution_id], (
        f"the plan lists {len(ids)} waiting execution(s); the refused read must not add one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
