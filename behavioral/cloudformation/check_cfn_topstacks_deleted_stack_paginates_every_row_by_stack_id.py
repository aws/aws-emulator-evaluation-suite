"""cfn-topstacks-deleted-stack-paginates-every-row-by-stack-id."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-topstacks-deleted-stack-paginates-every-row-by-stack-id"
GROUP = "stack-resource-inventory"
SERVICES = ["cloudformation"]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A deleted 105-resource stack still lists by its StackId as a 100-row page with a NextToken and
    a final page of 5, every row DELETE_COMPLETE, so a tally of a deleted stack's history pages the
    same way a live one does.
    """
    name = ctx.unique_name("sim2real-scn-topstk-")
    resources = _handles(105)
    stack_id = _create(ctx, name, _template(resources))
    _delete_stack(ctx, name)
    cfn = ctx.client("cloudformation")

    first = cfn.list_stack_resources(StackName=stack_id)
    assert len(first["StackResourceSummaries"]) == 100, (
        f"page one by StackId holds {len(first['StackResourceSummaries'])} summaries, expected a "
        f"full page of 100"
    )
    assert first.get("NextToken"), "page one of the deleted 105-resource stack carried no NextToken"
    second = cfn.list_stack_resources(StackName=stack_id, NextToken=first["NextToken"])
    assert len(second["StackResourceSummaries"]) == 5, (
        f"page two holds {len(second['StackResourceSummaries'])} summaries, expected the last 5"
    )
    assert not second.get("NextToken"), (
        f"the last page must carry no NextToken; got {second.get('NextToken')!r}"
    )
    rows = first["StackResourceSummaries"] + second["StackResourceSummaries"]
    ids = [r["LogicalResourceId"] for r in rows]
    assert sorted(ids) == sorted(resources), (
        f"the two pages must cover every declared resource exactly once; {len(ids)} ids, "
        f"{len(set(ids))} distinct, missing {sorted(set(resources) - set(ids))!r}"
    )
    statuses = sorted({r["ResourceStatus"] for r in rows})
    assert statuses == ["DELETE_COMPLETE"], (
        f"every row of a deleted stack must be DELETE_COMPLETE; got {statuses!r}"
    )


# ===== helpers =====
#: Every stack poll is bounded by this many seconds; a stack of WaitConditionHandles settles in
#: seconds and a rolled-back or deleted one well inside it.
_STACK_DEADLINE_S = 300

_CREATE_TERMINAL = ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "GONE")
_UPDATE_TERMINAL = ("UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE",
                    "UPDATE_ROLLBACK_FAILED", "GONE")


def _template(resources: dict) -> str:
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources},
                      sort_keys=True)


def _handles(n: int, prefix: str = "Handle") -> dict:
    """n WaitConditionHandles: a resource CloudFormation creates by itself, in seconds, for free."""
    return {f"{prefix}{i:03d}": {"Type": "AWS::CloudFormation::WaitConditionHandle"} for i in range(n)}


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


def _stack_status(ctx, name: str) -> str:
    """The stack's status by NAME, or "GONE" once CloudFormation no longer resolves the name."""
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=name)["Stacks"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError" and "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _await(ctx, name: str, terminal) -> str:
    return _poll(lambda: _stack_status(ctx, name), lambda s: s in terminal,
                 description=f"stack {name} reached one of {tuple(terminal)!r}")


def _delete_stack(ctx, name: str) -> None:
    """Delete by name and wait for the name to stop resolving; raises when the stack survives."""
    cfn = ctx.client("cloudformation")
    if _stack_status(ctx, name) == "GONE":
        return
    cfn.delete_stack(StackName=name)
    status = _await(ctx, name, ("GONE", "DELETE_FAILED"))
    if status == "DELETE_FAILED":
        stuck = [r["LogicalResourceId"] for r in _summaries(ctx, name)
                 if r["ResourceStatus"] == "DELETE_FAILED"]
        cfn.delete_stack(StackName=name, RetainResources=stuck)
        status = _await(ctx, name, ("GONE", "DELETE_FAILED"))
    if status != "GONE":
        raise AssertionError(f"stack {name} ended {status!r}, not deleted")


def _create(ctx, name: str, body: str) -> str:
    """create_stack with the delete registered FIRST; waits for CREATE_COMPLETE, returns the StackId."""
    ctx.verify_account_safety()
    ctx.on_cleanup(lambda: _delete_stack(ctx, name))  # BEFORE the create: a kill mid-create strands nothing
    stack_id = ctx.client("cloudformation").create_stack(
        StackName=name, TemplateBody=body, Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    status = _await(ctx, name, _CREATE_TERMINAL)
    assert status == "CREATE_COMPLETE", (
        f"stack {name} reached {status!r}, expected CREATE_COMPLETE -- read its stack events"
    )
    return stack_id


def _summaries(ctx, stack: str) -> list:
    """Every ListStackResources summary, following NextToken."""
    out: list = []
    for page in ctx.client("cloudformation").get_paginator("list_stack_resources").paginate(
            StackName=stack):
        out.extend(page["StackResourceSummaries"])
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
