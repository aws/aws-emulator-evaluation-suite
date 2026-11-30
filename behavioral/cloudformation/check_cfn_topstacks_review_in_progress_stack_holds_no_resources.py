"""cfn-topstacks-review-in-progress-stack-holds-no-resources."""

from __future__ import annotations

import json
import sys
import time

from behavioral_harness import tags

CHECK = "cfn-topstacks-review-in-progress-stack-holds-no-resources"
GROUP = "stack-status-filter"
SERVICES = ["cloudformation"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack minted by a CREATE change set is REVIEW_IN_PROGRESS, inactive, and has no resources.

    The active filter excludes it, the REVIEW_IN_PROGRESS filter lists it alone, and
    ListStackResources returns an empty list rather than the change set's would-be resources.
    """
    prefix = ctx.unique_name("sim2real-scn-topstk-")
    live, review = prefix + "-live", prefix + "-review"
    _create(ctx, live, _template(_handles(1)))
    ctx.on_cleanup(lambda: _delete_net(ctx, review))  # BEFORE the change set mints the stack
    ctx.client("cloudformation").create_change_set(
        StackName=review, ChangeSetName="sim2real-review", ChangeSetType="CREATE",
        TemplateBody=_template({**_handles(3), "Topic": _topic()}))
    status = _poll(lambda: _stack_status(ctx, review), lambda s: s != "GONE",
                   description=f"stack {review} exists")
    assert status == "REVIEW_IN_PROGRESS", f"the change-set stack reports {status!r}"

    assert sorted(_listed(ctx, prefix, _ACTIVE)) == [live], (
        f"the active filter must list only {live!r}; it lists {sorted(_listed(ctx, prefix, _ACTIVE))!r}"
    )
    assert sorted(_listed(ctx, prefix, ["REVIEW_IN_PROGRESS"])) == [review], (
        f"REVIEW_IN_PROGRESS must list {review!r}"
    )
    rows = _summaries(ctx, review)
    assert rows == [], (
        f"a stack whose CREATE change set was never executed has no resources; got "
        f"{sorted(r['LogicalResourceId'] for r in rows)!r}"
    )


# ===== self-contained plumbing =====
#: Every stack poll is bounded by this many seconds. A rolled-back create of the cheap resource
#: types used here was measured at 15 s and a WaitConditionHandle-only stack at 6 s.
_STACK_DEADLINE_S = 300

_CREATE_TERMINAL = ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "GONE")
_UPDATE_TERMINAL = ("UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE",
                    "UPDATE_ROLLBACK_FAILED", "GONE")
_ACTIVE = ["CREATE_COMPLETE", "UPDATE_COMPLETE"]


def _template(resources: dict, description: str | None = None) -> str:
    body = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}
    if description is not None:
        body["Description"] = description
    return json.dumps(body, sort_keys=True)


def _handles(n: int, prefix: str = "Handle") -> dict:
    """n WaitConditionHandles: a resource CloudFormation creates by itself, in seconds, for free."""
    return {f"{prefix}{i:03d}": {"Type": "AWS::CloudFormation::WaitConditionHandle"} for i in range(n)}


def _topic() -> dict:
    return {"Type": "AWS::SNS::Topic"}


def _parameter() -> dict:
    return {"Type": "AWS::SSM::Parameter", "Properties": {"Type": "String", "Value": "sim2real"}}


def _log_group(retention: int = 1) -> dict:
    return {"Type": "AWS::Logs::LogGroup", "Properties": {"RetentionInDays": retention}}


def _poll(probe, predicate, *, timeout_s=float(_STACK_DEADLINE_S), interval_s=3.0,
          description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS (real AWS refuses it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS refuses it, so there is no error code")


def _stack_status(ctx, name: str) -> str:
    """The stack's status by NAME, or "GONE" once CloudFormation no longer resolves the name."""
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=name)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _await(ctx, name: str, terminal) -> str:
    return _poll(lambda: _stack_status(ctx, name), lambda s: s in terminal,
                 description=f"stack {name} reached one of {tuple(terminal)!r}")


def _delete_stack(ctx, name: str) -> int:
    """Delete by name and wait; 0 when the name no longer resolves. Retains a DELETE_FAILED resource."""
    cfn = ctx.client("cloudformation")
    if _stack_status(ctx, name) == "GONE":
        return 0
    cfn.delete_stack(StackName=name)
    status = _await(ctx, name, ("GONE", "DELETE_FAILED"))
    if status == "DELETE_FAILED":
        stuck = [r["LogicalResourceId"] for r in _summaries(ctx, name)
                 if r["ResourceStatus"] == "DELETE_FAILED"]
        cfn.delete_stack(StackName=name, RetainResources=stuck)
        status = _await(ctx, name, ("GONE", "DELETE_FAILED"))
    return 0 if status == "GONE" else 1


def _delete_net(ctx, name: str) -> None:
    """The on_cleanup slot: never raises, reports a leak on stderr."""
    try:
        rc = _delete_stack(ctx, name)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(
            f"stack {name} delete raised {type(exc).__name__}: {exc}"
        ) from exc
    if rc != 0:
        raise RuntimeError(f"stack {name} did not reach DELETE_COMPLETE")


def _create(ctx, name: str, body: str, *, expect: str = "CREATE_COMPLETE", wait: bool = True) -> str:
    """create_stack with the delete registered FIRST; returns the StackId."""
    ctx.verify_account_safety()
    ctx.on_cleanup(lambda: _delete_net(ctx, name))  # BEFORE the create: a kill mid-create strands nothing
    stack_id = ctx.client("cloudformation").create_stack(
        StackName=name, TemplateBody=body, Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    if wait:
        status = _await(ctx, name, _CREATE_TERMINAL)
        assert status == expect, (
            f"stack {name} reached {status!r}, expected {expect!r} -- read its stack events"
        )
    return stack_id


def _summaries(ctx, stack: str) -> list:
    """Every ListStackResources summary, following NextToken. A stack's page holds at most 100."""
    out: list = []
    for page in ctx.client("cloudformation").get_paginator("list_stack_resources").paginate(
            StackName=stack):
        out.extend(page["StackResourceSummaries"])
    return out


def _listed(ctx, prefix: str, statuses) -> dict:
    """{StackName: summary} for every stack whose name starts with prefix, under a status filter."""
    out: dict = {}
    pages = ctx.client("cloudformation").get_paginator("list_stacks").paginate(
        StackStatusFilter=list(statuses))
    for page in pages:
        for s in page["StackSummaries"]:
            if s["StackName"].startswith(prefix):
                out[s["StackName"]] = s
    return out


def _tally(summaries) -> dict:
    """{ResourceType: count}, the per-type breakdown the task reports."""
    out: dict = {}
    for r in summaries:
        out[r["ResourceType"]] = out.get(r["ResourceType"], 0) + 1
    return out


def _declared(body: str) -> dict:
    """{ResourceType: count} straight from the template text, so the expectation is never frozen."""
    out: dict = {}
    for res in json.loads(body)["Resources"].values():
        out[res["Type"]] = out.get(res["Type"], 0) + 1
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
