"""get-plan-execution-returns-every-step-state-without-next-token."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-plan-execution-returns-every-step-state-without-next-token"
GROUP = "pagination"
SERVICES = ["arc-region-switch"]

_STEPS = ("ApproveA", "ApproveB", "ApproveC")
_SETTLED = ("completed", "completedWithExceptions", "canceled", "failed", "planExecutionTimedOut")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _backoff(call, codes, tries=8):
    """Call ``call`` again while it answers one of ``codes`` (a new role or plan not visible yet)."""
    for n in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or n == tries - 1:
                raise
            time.sleep(min(1.5 * 2 ** n, 10.0))
    raise AssertionError("unreachable")


def _poll(ctx, read, done, what, cap_s=180.0):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value on timeout."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    end = time.monotonic() + max(5.0, min(cap_s, left - 60))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached; last read {value!r}")
        time.sleep(2)


def _plan_role(ctx, iam):
    """A role the service runs the plan as, which this account may also assume to approve steps."""
    name = ctx.unique_name("sim2real-rsstep-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "arc-region-switch.amazonaws.com"},
         "Action": "sts:AssumeRole"},
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
         "Action": "sts:AssumeRole"},
    ]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"role ARN is not the role this account created: {arn!r}")
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "arc-region-switch:ApprovePlanExecutionStep",
         "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="approve-steps", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="approve-steps"), "NoSuchEntity"))
    return arn


def _drop_plan(ctx, arc, plan_arn):
    """Delete the plan and wait until it reads as gone, so its role outlives it."""
    arc.delete_plan(arn=plan_arn)

    def gone():
        try:
            arc.get_plan(arn=plan_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(ctx, gone, bool, "the deleted plan reading as not found", cap_s=60.0)


def _settle(ctx, arc, plan_arn, eid):
    """Cancel the execution unless it already ended, then wait for a settled state."""
    state = arc.get_plan_execution(planArn=plan_arn, executionId=eid)["executionState"]
    if state not in _SETTLED:
        arc.cancel_plan_execution(planArn=plan_arn, executionId=eid)
        _poll(ctx, lambda: arc.get_plan_execution(planArn=plan_arn, executionId=eid)["executionState"],
              lambda s: s in _SETTLED, "a settled execution after cancel", cap_s=90.0)


def _waiting_execution(ctx, arc):
    """A three-approval plan and one activate execution of it held at its first approval."""
    # A plan spans two Regions; the second is plan metadata only and is never called.
    other = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    role_arn = _plan_role(ctx, ctx.client("iam"))
    steps = [{"name": s, "executionBlockType": "ManualApproval",
              "executionBlockConfiguration": {"executionApprovalConfig": {
                  "approvalRole": role_arn, "timeoutMinutes": 60}}} for s in _STEPS]
    plan_arn = _backoff(lambda: arc.create_plan(
        name=ctx.unique_name("sim2real-rss-")[:32].rstrip("-"),
        regions=[other, ctx.region], recoveryApproach="activePassive", primaryRegion=other,
        executionRole=role_arn, workflows=[{"workflowTargetAction": "activate", "steps": steps}],
        tags={"sim2real": CHECK}), ("AccessDeniedException", "IllegalArgumentException"))["plan"]["arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_plan(ctx, arc, plan_arn), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:arc-region-switch::{ctx.account}:plan/[A-Za-z0-9-]+:[a-z0-9]{{6}}",
                        plan_arn), f"plan ARN has an unexpected form: {plan_arn!r}"

    eid = _backoff(lambda: arc.start_plan_execution(
        planArn=plan_arn, targetRegion=ctx.region, action="activate"),
        ("AccessDeniedException", "IllegalArgumentException", "ResourceNotFoundException"))["executionId"]
    ctx.on_cleanup(_teardown(lambda: _settle(ctx, arc, plan_arn, eid), "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}/[0-9a-f]{{16}}", eid), (
        f"executionId {eid!r} is not the execution Region, a slash and 16 hex digits")
    _poll(ctx, lambda: arc.get_plan_execution(planArn=plan_arn, executionId=eid)["executionState"],
          lambda s: s == "pendingManualApproval", "pendingManualApproval")
    return role_arn, plan_arn, eid


def _states(arc, plan_arn, eid, **extra):
    """One GetPlanExecution answer reduced to its step names, statuses and nextToken."""
    got = arc.get_plan_execution(planArn=plan_arn, executionId=eid, **extra)
    return [(s["name"], s.get("status")) for s in got.get("stepStates", [])], got.get("nextToken")


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetPlanExecution returns the state of every workflow step in one answer, in workflow order and
    with no nextToken, even at maxResults=1, before and after an approval moves the workflow on.

    Reference: https://docs.aws.amazon.com/arc-region-switch/latest/api/API_GetPlanExecution.html
    """
    arc = ctx.client("arc-region-switch")
    role_arn, plan_arn, eid = _waiting_execution(ctx, arc)

    defined = [s["name"] for s in arc.get_plan(arn=plan_arn)["plan"]["workflows"][0]["steps"]]
    assert defined == list(_STEPS), f"GetPlan lists steps {defined!r}, expected {list(_STEPS)!r}"

    held, token = _states(arc, plan_arn, eid, maxResults=1)
    assert held == [(defined[0], "pendingApproval"), (defined[1], "notStarted"), (defined[2], "notStarted")], (
        f"at maxResults=1 the held execution read {held!r}, expected all three steps in workflow order")
    assert token is None, f"a step-state read at maxResults=1 carried nextToken {token!r}"
    wide, wide_token = _states(arc, plan_arn, eid, maxResults=100)
    assert (wide, wide_token) == (held, None), (
        f"maxResults=100 read {wide!r} with token {wide_token!r}, unlike maxResults=1's {held!r}")

    creds = _backoff(lambda: ctx.client("sts").assume_role(
        RoleArn=role_arn, RoleSessionName="sim2real-approver"), ("AccessDenied",))["Credentials"]
    approver = ctx.client("arc-region-switch", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    _backoff(lambda: approver.approve_plan_execution_step(
        planArn=plan_arn, executionId=eid, stepName=defined[0], approval="approve"),
        ("AccessDeniedException",))

    moved = _poll(ctx, lambda: _states(arc, plan_arn, eid, maxResults=1),
                  lambda r: (defined[1], "pendingApproval") in r[0], f"step {defined[1]} pendingApproval")
    after, after_token = moved
    assert after == [(defined[0], "completed"), (defined[1], "pendingApproval"), (defined[2], "notStarted")], (
        f"after approving {defined[0]} the maxResults=1 read was {after!r}")
    assert after_token is None, f"the read after the approval carried nextToken {after_token!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
