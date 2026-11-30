"""list-plan-executions-next-token-walks-every-execution-once."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-plan-executions-next-token-walks-every-execution-once"
GROUP = "pagination"
SERVICES = ["arc-region-switch"]

_DONE = ("completed", "completedWithExceptions", "canceled", "failed", "planExecutionTimedOut")
_RUNS = 3


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paging ListPlanExecutions one item at a time returns each execution of the plan exactly once,
    and only the last page omits nextToken.

    Reference: https://docs.aws.amazon.com/arc-region-switch/latest/api/API_ListPlanExecutions.html
    """
    arc = ctx.client("arc-region-switch")
    role_arn = _approver_role(ctx)
    plan_arn = _gated_plan(ctx, arc, role_arn)
    _wait_regional(arc, plan_arn)

    started = []
    for _ in range(_RUNS):
        eid = _start(arc, plan_arn, ctx.region)
        ctx.on_cleanup(lambda e=eid: _halt(arc, plan_arn, e))
        started.append(eid)
        _until_state(arc, plan_arn, eid, ("pendingManualApproval",))
        arc.cancel_plan_execution(planArn=plan_arn, executionId=eid, comment="paging fixture")
        _until_state(arc, plan_arn, eid, ("canceled",))

    pages = []
    token = None
    for _ in range(_RUNS + 3):
        kwargs = {"planArn": plan_arn, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = arc.list_plan_executions(**kwargs)
        pages.append([item["executionId"] for item in page["items"]])
        token = page.get("nextToken")
        if not token:
            break
    assert not token, f"paging did not end within {_RUNS + 3} pages of one item: {pages!r}"

    seen = [eid for page in pages for eid in page]
    assert all(len(page) <= 1 for page in pages), f"a page exceeded maxResults=1: {pages!r}"
    assert len(seen) == len(set(seen)), f"an execution repeated across pages: {pages!r}"
    assert sorted(seen) == sorted(started), (
        f"pages held {len(seen)} execution(s), expected the {len(started)} started: "
        f"missing {len(set(started) - set(seen))}, extra {len(set(seen) - set(started))}"
    )
    assert all(pages[:-1]), f"a page before the last was empty: {pages!r}"

    whole = arc.list_plan_executions(planArn=plan_arn)
    assert "nextToken" not in whole, "an unpaged list of three executions returned a nextToken"
    assert sorted(i["executionId"] for i in whole["items"]) == sorted(started), (
        f"the unpaged list held {len(whole['items'])} execution(s), expected {len(started)}"
    )
    states = {i["executionState"] for i in whole["items"]}
    assert states == {"canceled"}, f"expected every listed execution canceled, got {states!r}"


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
