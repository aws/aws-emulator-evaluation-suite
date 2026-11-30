"""get-plan-execution-steps-follow-approvals-unissued-execution-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-plan-execution-steps-follow-approvals-unissued-execution-rejected"
GROUP = "state"
SERVICES = ["arc-region-switch"]

_GATES = ("GateOne", "GateTwo", "GateThree")
_DONE = ("completed", "completedWithExceptions", "failed", "canceled")


def _gone(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _wait_for(ctx, read, ready, what, limit_s=150.0):
    """Read until ``ready(result)``; raise naming ``what`` and the last read on timeout."""
    left = ctx.time_left()
    end = time.monotonic() + (min(limit_s, left - 30) if left else limit_s)
    while True:
        last = read()
        if ready(last):
            return last
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached; last read {last!r}")
        time.sleep(2)


def _with_retry(fn, codes, attempts=8):
    """Call ``fn``, backing off on ``codes`` that IAM or plan propagation produce."""
    for n in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or n == attempts - 1:
                raise
            time.sleep(min(2 ** n, 10))
    raise AssertionError("unreachable")


def _step_pages(arc, arn, execution_id):
    """Every page of step states GetPlanExecution returns at maxResults=1, following any nextToken;
    the caller grades only the joined list, so paging is tolerated, not required."""
    pages = []
    kwargs = {"planArn": arn, "executionId": execution_id, "maxResults": 1}
    while True:
        page = arc.get_plan_execution(**kwargs)
        pages.append(page.get("stepStates", []))
        token = page.get("nextToken")
        if not token:
            return pages
        assert len(pages) < 10, f"paging did not end after {len(pages)} pages: {pages!r}"
        kwargs["nextToken"] = token


def _approver_role(ctx, iam):
    name = ctx.unique_name("sim2real-arcpage-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "arc-region-switch.amazonaws.com"},
             "Action": "sts:AssumeRole"},
            {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "sts:AssumeRole"},
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "arc-region-switch:*", "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="region-switch", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="region-switch"), "NoSuchEntity"))
    return arn


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetPlanExecution step states reflect each approval as it is written, once each in the order
    the workflow runs its steps; an execution id the plan never issued is not found.

    Reference: https://docs.aws.amazon.com/r53recovery/latest/dg/manual-approval-block.html
    """
    arc_plan = ctx.client("arc-region-switch")
    arc = ctx.client("arc-region-switch", region=ctx.region)
    # A plan names two Regions; the second is plan metadata only and is never called.
    other = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    role_arn = _approver_role(ctx, ctx.client("iam"))

    steps = [
        {"name": g, "executionBlockType": "ManualApproval",
         "executionBlockConfiguration": {
             "executionApprovalConfig": {"approvalRole": role_arn, "timeoutMinutes": 30}}}
        for g in _GATES
    ]
    plan = _with_retry(lambda: arc_plan.create_plan(
        name=ctx.unique_name("sim2real-pg-")[:32].rstrip("-"),
        regions=[other, ctx.region], recoveryApproach="activePassive", primaryRegion=other,
        executionRole=role_arn, workflows=[{"workflowTargetAction": "activate", "steps": steps}],
        tags={"sim2real": CHECK},
    ), ("AccessDeniedException", "IllegalArgumentException"))["plan"]
    arn = plan["arn"]
    ctx.on_cleanup(_gone(lambda: arc_plan.delete_plan(arn=arn), "ResourceNotFoundException"))

    execution_id = _with_retry(
        lambda: arc.start_plan_execution(planArn=arn, targetRegion=ctx.region, action="activate"),
        ("AccessDeniedException", "IllegalArgumentException", "ResourceNotFoundException"),
    )["executionId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}/[0-9a-f]{{16}}", execution_id), (
        f"executionId {execution_id!r} is not the execution Region, a slash and 16 hex digits")
    ctx.on_cleanup(_gone(
        lambda: _settle(ctx, arc, arn, execution_id), "ResourceNotFoundException"))

    sts = ctx.client("sts")
    creds = _with_retry(lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName="sim2real-approver"), ("AccessDenied",))["Credentials"]
    approver = ctx.client("arc-region-switch", region=ctx.region, creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    for gate in _GATES:
        _wait_for(
            ctx, lambda: [s for p in _step_pages(arc, arn, execution_id) for s in p],
            lambda states, g=gate: any(
                s["name"] == g and s.get("status") == "pendingApproval" for s in states),
            f"step {gate} pendingApproval",
        )
        _with_retry(lambda g=gate: approver.approve_plan_execution_step(
            planArn=arn, executionId=execution_id, stepName=g, approval="approve"),
            ("AccessDeniedException",))
        seen = _wait_for(
            ctx, lambda: [s for p in _step_pages(arc, arn, execution_id) for s in p],
            lambda states, g=gate: any(
                s["name"] == g and s.get("status") == "completed" for s in states),
            f"step {gate} completed after its approval",
        )
        names = [s["name"] for s in seen]
        assert names == [g for g in _GATES if g in names], (
            f"after approving {gate}, paged step states read {names!r}, not once each in "
            f"workflow order {list(_GATES)!r}")

    final = _wait_for(
        ctx, lambda: arc.get_plan_execution(planArn=arn, executionId=execution_id),
        lambda r: r["executionState"] in _DONE, "a terminal execution state",
    )
    assert final["executionState"] == "completed", (
        f"execution ended {final['executionState']!r}, expected 'completed'")
    whole = final.get("stepStates", [])
    assert "nextToken" not in final, f"an unpaged read of 3 steps returned a nextToken: {final!r}"

    paged = [s for p in _step_pages(arc, arn, execution_id) for s in p]
    assert [s["name"] for s in paged] == list(_GATES), (
        f"paged step states {[s['name'] for s in paged]!r}, expected {list(_GATES)!r}")
    assert [s["name"] for s in whole] == list(_GATES), (
        f"unpaged step states {[s['name'] for s in whole]!r}, expected {list(_GATES)!r}")
    assert [s["status"] for s in paged] == ["completed"] * 3, (
        f"step statuses {[s['status'] for s in paged]!r}, expected all 'completed'")
    for before, after in zip(paged, paged[1:]):
        assert after["startTime"] >= before["endTime"], (
            f"{after['name']} started at {after['startTime']} before {before['name']} ended at "
            f"{before['endTime']}; the workflow runs its steps in sequence")

    # A well-formed id, the execution Region and 16 hex digits, that this plan never issued.
    unissued = f"{ctx.region}/ffffffffffffffff"
    assert unissued != execution_id, "the unissued execution id equals the real one"
    got = _refusal(lambda: arc.get_plan_execution(planArn=arn, executionId=unissued))
    want = ("ResourceNotFoundException", "Execution not found for execution: ffffffffffffffff")
    assert got == want, f"an execution id the plan never issued gave {got!r}, expected {want!r}"

    listed = [e["executionId"] for page in arc.get_paginator("list_plan_executions").paginate(
        planArn=arn) for e in page["items"]]
    assert listed == [execution_id], (
        f"the plan lists {len(listed)} execution(s), expected exactly the one started")

def _settle(ctx, arc, arn, execution_id):
    """Cancel the execution unless it already ended, and wait for a terminal state."""
    state = arc.get_plan_execution(planArn=arn, executionId=execution_id)["executionState"]
    if state not in _DONE:
        arc.cancel_plan_execution(planArn=arn, executionId=execution_id)
        _wait_for(ctx, lambda: arc.get_plan_execution(planArn=arn, executionId=execution_id),
                  lambda r: r["executionState"] in _DONE, "a terminal state after cancel", 50)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
