"""list-plan-executions-unissued-next-token-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-plan-executions-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["arc-region-switch"]

_DONE = ("completed", "completedWithExceptions", "canceled", "failed", "planExecutionTimedOut")
_FORGED = "forged-page-token-never-issued"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListPlanExecutions refuses a nextToken it never issued with ValidationException, while the
    token it did issue for the same plan still returns the remaining page.

    Reference: https://docs.aws.amazon.com/arc-region-switch/latest/api/API_ListPlanExecutions.html
    """
    arc = ctx.client("arc-region-switch")
    role_arn = _approver_role(ctx)
    plan_arn = _gated_plan(ctx, arc, role_arn)
    _wait_regional(arc, plan_arn)

    started = []
    for _ in range(2):
        eid = _start(arc, plan_arn, ctx.region)
        ctx.on_cleanup(lambda e=eid: _halt(arc, plan_arn, e))
        started.append(eid)
        _until_state(arc, plan_arn, eid, ("pendingManualApproval",))
        arc.cancel_plan_execution(planArn=plan_arn, executionId=eid, comment="token fixture")
        _until_state(arc, plan_arn, eid, ("canceled",))

    first = arc.list_plan_executions(planArn=plan_arn, maxResults=1)
    issued = first.get("nextToken")
    assert len(first["items"]) == 1, f"expected one item on the first page, got {len(first['items'])}"
    assert issued, "two executions paged one at a time returned no nextToken on the first page"

    got = _refusal(lambda: arc.list_plan_executions(planArn=plan_arn, maxResults=1, nextToken=_FORGED))
    assert got == ("ValidationException", f"Failed to decrypt or deserialize the token: {_FORGED}"), (
        f"expected ValidationException for a token the service never issued, got {got!r}"
    )

    second = arc.list_plan_executions(planArn=plan_arn, maxResults=1, nextToken=issued)
    assert len(second["items"]) == 1, f"the issued token returned {len(second['items'])} item(s), expected 1"
    assert "nextToken" not in second, "the last of two one-item pages still carried a nextToken"
    both = [first["items"][0]["executionId"], second["items"][0]["executionId"]]
    assert sorted(both) == sorted(started), (
        f"the two pages did not hold the two started executions: {len(set(both) & set(started))} matched"
    )


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; an accepted call fails the check."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded where AWS refuses it")


def _approver_role(ctx):
    """A role Region switch may assume to run the plan, also named as its approval role."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-rspage-")[:64]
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

    def _remove():
        for undo in (
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="step-approval"),
            lambda: iam.delete_role(RoleName=name),
        ):
            try:
                undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise

    ctx.on_cleanup(_remove)
    iam.put_role_policy(
        RoleName=name,
        PolicyName="step-approval",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "arc-region-switch:ApprovePlanExecutionStep",
                "Resource": "*",
            }],
        }),
    )
    return arn


def _gated_plan(ctx, arc, role_arn):
    """An active/passive plan whose activate workflow stops at one manual approval."""
    # The plan's second Region is metadata only: nothing is created or called there.
    partner = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    step = {
        "name": "Hold",
        "executionBlockType": "ManualApproval",
        "executionBlockConfiguration": {
            "executionApprovalConfig": {"approvalRole": role_arn, "timeoutMinutes": 30}
        },
    }
    request = {
        "name": ctx.unique_name("sim2real-rsp-")[:32].rstrip("-"),
        "regions": [partner, ctx.region],
        "recoveryApproach": "activePassive",
        "primaryRegion": partner,
        "executionRole": role_arn,
        "workflows": [{"workflowTargetAction": "activate", "steps": [step]}],
        "tags": {"sim2real": CHECK},
    }
    arn = _retry_role_use(lambda: arc.create_plan(**request))["plan"]["arn"]
    ctx.on_cleanup(lambda: _drop_plan(arc, arn))
    return arn


def _retry_role_use(call):
    """Retry a call while a role just created is not yet usable by the service."""
    delay = 2.0
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDeniedException", "IllegalArgumentException"):
                raise
            if attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 8.0)
    raise AssertionError("unreachable")


def _drop_plan(arc, arn):
    try:
        arc.delete_plan(arn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            arc.get_plan(arn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(1)
    raise AssertionError("the deleted plan was still readable after 30 s")


def _wait_regional(arc, arn, budget_s=90.0):
    """Poll until the Regional data plane knows the plan the control plane just stored."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            arc.get_plan_in_region(arn=arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the plan never reached the Regional data plane in {budget_s}s")
        time.sleep(2)


def _start(arc, arn, region):
    delay = 2.0
    for attempt in range(8):
        try:
            return arc.start_plan_execution(planArn=arn, targetRegion=region, action="activate")[
                "executionId"
            ]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("ResourceNotFoundException", "AccessDeniedException", "IllegalArgumentException"):
                raise
            if attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 8.0)
    raise AssertionError("unreachable")


def _until_state(arc, arn, eid, wanted, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    state = None
    while True:
        state = arc.get_plan_execution(planArn=arn, executionId=eid)["executionState"]
        if state in wanted:
            return
        if state in _DONE:
            raise AssertionError(f"execution settled in {state!r}, expected one of {wanted!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {state!r} after {budget_s}s, expected {wanted!r}")
        time.sleep(2)


def _halt(arc, arn, eid):
    """Cancel an execution that is still running and wait until it settles."""
    try:
        state = arc.get_plan_execution(planArn=arn, executionId=eid)["executionState"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if state in _DONE:
        return
    arc.cancel_plan_execution(planArn=arn, executionId=eid)
    deadline = time.monotonic() + 45
    while True:
        if arc.get_plan_execution(planArn=arn, executionId=eid)["executionState"] in _DONE:
            return
        if time.monotonic() > deadline:
            raise AssertionError("a cancelled execution did not settle in 45 s")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
