"""list-plan-executions-reflects-each-started-execution."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-plan-executions-reflects-each-started-execution"
GROUP = "pagination"
SERVICES = ["arc-region-switch"]

_DONE = ("completed", "completedWithExceptions", "canceled", "failed", "planExecutionTimedOut")


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """An execution just started appears in ListPlanExecutions with the state GetPlanExecution reports,
    follows it to canceled, and the state filter moves it between the two lists.

    Reference: https://docs.aws.amazon.com/arc-region-switch/latest/api/API_ListPlanExecutions.html
    """
    arc = ctx.client("arc-region-switch")
    role_arn = _approver_role(ctx)
    plan_arn = _gated_plan(ctx, arc, role_arn)
    _wait_regional(arc, plan_arn)

    first = _start(arc, plan_arn, ctx.region)
    ctx.on_cleanup(lambda: _halt(arc, plan_arn, first))
    _until_state(arc, plan_arn, first, ("pendingManualApproval",))
    detail = arc.get_plan_execution(planArn=plan_arn, executionId=first)

    entry = _listed(arc, plan_arn, first, lambda e: e["executionState"] == "pendingManualApproval")
    for field in ("executionAction", "executionRegion", "mode", "startTime"):
        assert entry[field] == detail[field], (
            f"listed {field} {entry[field]!r} differs from GetPlanExecution's {detail[field]!r}"
        )
    assert entry["planArn"] == plan_arn, "the listed execution names another plan"
    assert entry["executionAction"] == "activate", f"listed action {entry['executionAction']!r}"
    assert entry["executionRegion"] == ctx.region, f"listed Region {entry['executionRegion']!r}"
    assert "endTime" not in entry, "an execution awaiting approval was listed with an endTime"
    waiting = _ids(arc, plan_arn, "pendingManualApproval")
    assert first in waiting, "the state filter pendingManualApproval omitted the waiting execution"

    arc.cancel_plan_execution(planArn=plan_arn, executionId=first, comment="list fixture")
    done = _listed(arc, plan_arn, first, lambda e: e["executionState"] == "canceled")
    assert done["endTime"] >= done["startTime"], (
        f"listed endTime {done['endTime']!r} precedes startTime {done['startTime']!r}"
    )
    assert first in _ids(arc, plan_arn, "canceled"), "the state filter canceled omitted the canceled run"
    assert first not in _ids(arc, plan_arn, "pendingManualApproval"), (
        "the canceled execution is still listed under pendingManualApproval"
    )

    second = _start(arc, plan_arn, ctx.region)
    ctx.on_cleanup(lambda: _halt(arc, plan_arn, second))
    _until_state(arc, plan_arn, second, ("pendingManualApproval",))
    _listed(arc, plan_arn, second, lambda e: e["executionState"] == "pendingManualApproval")
    everything = _ids(arc, plan_arn, None)
    assert sorted(everything) == sorted([first, second]), (
        f"expected the plan's two executions listed once each, got {len(everything)} entries"
    )
    assert _ids(arc, plan_arn, "pendingManualApproval") == [second], (
        "pendingManualApproval should list only the second, still waiting, execution"
    )
    arc.cancel_plan_execution(planArn=plan_arn, executionId=second, comment="list fixture")
    _until_state(arc, plan_arn, second, ("canceled",))


def _ids(arc, plan_arn, state):
    """Every listed execution id of the plan, optionally filtered by state, across all pages."""
    ids, token = [], None
    for _ in range(10):
        kwargs = {"planArn": plan_arn}
        if state:
            kwargs["state"] = state
        if token:
            kwargs["nextToken"] = token
        page = arc.list_plan_executions(**kwargs)
        ids.extend(item["executionId"] for item in page["items"])
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ListPlanExecutions kept returning a nextToken after 10 pages")


def _listed(arc, plan_arn, eid, ready, budget_s=60.0):
    """Poll the plan's list until the execution appears and ``ready`` holds for its entry."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        token = None
        for _ in range(10):
            kwargs = {"planArn": plan_arn, "nextToken": token} if token else {"planArn": plan_arn}
            page = arc.list_plan_executions(**kwargs)
            for item in page["items"]:
                if item["executionId"] == eid:
                    last = item
            token = page.get("nextToken")
            if not token:
                break
        if last is not None and ready(last):
            return last
        if time.monotonic() > deadline:
            state = None if last is None else last["executionState"]
            raise AssertionError(f"execution not listed as expected in {budget_s}s; listed state {state!r}")
        time.sleep(2)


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
