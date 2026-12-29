"""start-plan-execution-reused-client-token-conflict-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-plan-execution-reused-client-token-conflict-rejected"
GROUP = "execution-lifecycle"
SERVICES = ["arc-region-switch"]

_ENDED = ("completed", "completedWithExceptions", "canceled", "failed")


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


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _until(read, done, budget_s, what):
    """Read every 2 s until ``done(value)``; raise naming ``what`` once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _execution_role(ctx):
    """A role the Region switch service may assume for the plan; the step never uses it."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-arsct-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "arc-region-switch.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _remove_plan(arc, arn):
    """DeletePlan is refused while an execution is still winding down; back off and retry."""
    pause = 2.0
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
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _stop(arc, plan_arn, execution_id):
    """Cancel the execution unless it has ended, then wait for its terminal state."""
    state = arc.get_plan_execution(planArn=plan_arn, executionId=execution_id)["executionState"]
    if state not in _ENDED:
        arc.cancel_plan_execution(planArn=plan_arn, executionId=execution_id)
    _until(
        lambda: arc.get_plan_execution(planArn=plan_arn, executionId=execution_id)[
            "executionState"
        ],
        lambda s: s in _ENDED, 60, "a terminal execution state",
    )


def _first_start(arc, **kwargs):
    """A plan just created reaches the Regional execution API a few seconds later (404 first)."""
    pause = 2.0
    for attempt in range(8):
        try:
            return arc.start_plan_execution(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A StartPlanExecution clientToken replays its own request but refuses other parameters with
    ConflictException: the plan keeps one execution, and once it ends a new token starts another."""
    arc = ctx.client("arc-region-switch")
    role_arn = _execution_role(ctx)
    peer_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    plan_arn = arc.create_plan(
        name=ctx.unique_name("sim2real-arsct-")[:32].rstrip("-"),
        regions=[peer_region, ctx.region],
        recoveryApproach="activePassive",
        primaryRegion=peer_region,
        executionRole=role_arn,
        workflows=[{
            "workflowTargetAction": "activate",
            "steps": [{
                "name": "HoldForSignOff",
                "executionBlockType": "ManualApproval",
                "executionBlockConfiguration": {
                    "executionApprovalConfig": {"approvalRole": role_arn, "timeoutMinutes": 60}
                },
            }],
        }],
        tags={"sim2real": CHECK},
    )["plan"]["arn"]
    ctx.on_cleanup(lambda arn=plan_arn: _remove_plan(arc, arn))

    token = ctx.unique_name("sim2real-tok-")
    request = {
        "planArn": plan_arn, "targetRegion": ctx.region, "action": "activate",
        "comment": "first request", "clientToken": token,
    }
    execution_id = _first_start(arc, **request)["executionId"]
    ctx.on_cleanup(lambda eid=execution_id: _stop(arc, plan_arn, eid))

    replay = arc.start_plan_execution(**request)
    assert replay["executionId"] == execution_id, (
        f"replaying the identical request with its token started {replay['executionId']!r}, "
        f"expected the first execution {execution_id!r}"
    )

    got = _refusal(lambda: arc.start_plan_execution(**{**request, "comment": "second request"}))
    assert got == (
        "ConflictException",
        f"The clientToken '{token}' was already used with different request parameters.",
    ), f"reusing the token with another comment gave {got!r}"

    listed = _until(
        lambda: [
            item["executionId"]
            for page in arc.get_paginator("list_plan_executions").paginate(planArn=plan_arn)
            for item in page["items"]
        ],
        lambda ids: execution_id in ids, 60, "the first execution in ListPlanExecutions",
    )
    assert listed == [execution_id], (
        f"ListPlanExecutions holds {len(listed)} execution(s), expected only the first one"
    )
    kept = arc.get_plan_execution(planArn=plan_arn, executionId=execution_id)
    assert kept.get("comment") == "first request", (
        f"the first execution's comment reads {kept.get('comment')!r} after the refused request"
    )

    _stop(arc, plan_arn, execution_id)
    second = arc.start_plan_execution(
        **{**request, "comment": "second request", "clientToken": token + "-next"}
    )["executionId"]
    ctx.on_cleanup(lambda eid=second: _stop(arc, plan_arn, eid))
    assert second != execution_id, "a new token started no new execution"
    fresh = arc.get_plan_execution(planArn=plan_arn, executionId=second)
    assert fresh.get("comment") == "second request", (
        f"the execution under a new token carries comment {fresh.get('comment')!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
