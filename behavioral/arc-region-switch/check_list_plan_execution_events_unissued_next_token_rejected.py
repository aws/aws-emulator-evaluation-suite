"""list-plan-execution-events-unissued-next-token-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-plan-execution-events-unissued-next-token-rejected"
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


_UNISSUED = "page-marker-this-execution-never-issued"


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; an accepted call fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where AWS refuses it: {len(got.get('items', []))} items")


def _all_ids(arc, plan_arn, eid):
    """Event ids of one unpaged ListPlanExecutionEvents read."""
    got = arc.list_plan_execution_events(planArn=plan_arn, executionId=eid)
    assert "nextToken" not in got, f"an unpaged read of {len(got['items'])} events carried a nextToken"
    return [e["eventId"] for e in got["items"]]


def _walk(arc, plan_arn, eid, limit):
    """Event ids page by page at maxResults=1, following each issued nextToken to the last page."""
    pages, kwargs = [], {"planArn": plan_arn, "executionId": eid, "maxResults": 1}
    while True:
        page = arc.list_plan_execution_events(**kwargs)
        pages.append([e["eventId"] for e in page["items"]])
        token = page.get("nextToken")
        if not token:
            return pages
        assert len(pages) <= limit, f"paging went past {limit} pages of one event: {len(pages)}"
        kwargs["nextToken"] = token


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListPlanExecutionEvents pages a settled execution's events one at a time through the tokens it
    issues, each event once, and refuses a nextToken it never issued with ValidationException.

    Reference: https://docs.aws.amazon.com/arc-region-switch/latest/api/API_ListPlanExecutionEvents.html
    """
    arc = ctx.client("arc-region-switch")
    _, plan_arn, eid = _waiting_execution(ctx, arc)
    arc.cancel_plan_execution(planArn=plan_arn, executionId=eid, comment="settle before paging")
    _poll(ctx, lambda: arc.get_plan_execution(planArn=plan_arn, executionId=eid)["executionState"],
          lambda s: s == "canceled", "a canceled execution")

    # Events can still be recorded just after the state settles; page only a list that held still.
    for _ in range(6):
        before = _all_ids(arc, plan_arn, eid)
        pages = _walk(arc, plan_arn, eid, len(before) + 5)
        after = _all_ids(arc, plan_arn, eid)
        if before == after:
            break
        time.sleep(2)
    assert before == after, f"the event list kept changing: {len(before)} then {len(after)} events"
    assert len(after) >= 3, f"a started, held and canceled execution listed only {len(after)} events"

    seen = [i for p in pages for i in p]
    assert all(len(p) == 1 for p in pages), f"page sizes {[len(p) for p in pages]!r}, expected 1 each"
    assert len(seen) == len(set(seen)), f"an event repeated across pages: {len(seen) - len(set(seen))} repeats"
    assert seen == after, f"paged {len(seen)} events in another order or set than the {len(after)} unpaged"

    first = arc.list_plan_execution_events(planArn=plan_arn, executionId=eid, maxResults=1)
    issued = first.get("nextToken")
    assert isinstance(issued, str) and issued, f"the first page of {len(after)} events issued {issued!r}"
    got = _refusal(lambda: arc.list_plan_execution_events(
        planArn=plan_arn, executionId=eid, maxResults=1, nextToken=_UNISSUED))
    want = ("ValidationException", f"Failed to decrypt or deserialize the token: {_UNISSUED}")
    assert got == want, f"an unissued nextToken gave {got!r}, expected {want!r}"
    resumed = arc.list_plan_execution_events(
        planArn=plan_arn, executionId=eid, maxResults=1, nextToken=issued)
    assert [e["eventId"] for e in resumed["items"]] == after[1:2], (
        "the issued token did not resume at the second event after the refused one")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
