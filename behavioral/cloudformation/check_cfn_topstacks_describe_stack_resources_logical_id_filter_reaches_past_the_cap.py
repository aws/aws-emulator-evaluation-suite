"""cfn-topstacks-describe-stack-resources-logical-id-filter-reaches-past-the-cap."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-topstacks-describe-stack-resources-logical-id-filter-reaches-past-the-cap"
GROUP = "stack-resource-inventory"
SERVICES = ["cloudformation"]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """On a 103-resource stack, DescribeStackResources filtered by LogicalResourceId returns exactly
    the named resource even when the unfiltered call's 100-row cap left it out, so a caller can
    recover every resource the bulk form omits by asking for it by logical id.
    """
    name = ctx.unique_name("sim2real-scn-topstk-")
    resources = _handles(103)
    _create(ctx, name, _template(resources))
    cfn = ctx.client("cloudformation")

    listed = {r["LogicalResourceId"]: r for r in _summaries(ctx, name)}
    assert sorted(listed) == sorted(resources), (
        f"ListStackResources yielded {len(listed)} of the {len(resources)} declared resources"
    )
    bulk = {r["LogicalResourceId"] for r in cfn.describe_stack_resources(
        StackName=name)["StackResources"]}
    omitted = sorted(set(listed) - bulk)
    assert omitted, (
        f"the unfiltered DescribeStackResources returned {len(bulk)} rows for {len(listed)} "
        f"resources; the scenario needs a stack past its 100-row cap"
    )

    # One id the bulk call kept is the control: the filter must work on both sides of the cap.
    for logical in omitted + [sorted(bulk)[0]]:
        rows = cfn.describe_stack_resources(StackName=name, LogicalResourceId=logical)["StackResources"]
        got = [(r["LogicalResourceId"], r["ResourceType"], r["PhysicalResourceId"], r["StackName"])
               for r in rows]
        want = [(logical, "AWS::CloudFormation::WaitConditionHandle",
                 listed[logical]["PhysicalResourceId"], name)]
        assert got == want, (
            f"DescribeStackResources(LogicalResourceId={logical!r}) returned {got!r}, expected the "
            f"one row {want!r}"
        )


# ===== helpers (self-contained) =====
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
