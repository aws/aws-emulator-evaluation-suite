"""cfn-topstacks-in-place-update-flips-only-the-modified-resource."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-topstacks-in-place-update-flips-only-the-modified-resource"
GROUP = "stack-resource-inventory"
SERVICES = ["cloudformation", "ssm"]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An update that changes one parameter's Value in place lists that resource UPDATE_COMPLETE
    under its same physical id in both ListStackResources and DescribeStackResources, leaves the
    untouched resources CREATE_COMPLETE, and SSM serves the new value.
    """
    name = ctx.unique_name("sim2real-scn-topstk-")
    param_name = ctx.unique_name("sim2real-scn-topstk-p-")
    cfn = ctx.client("cloudformation")
    ssm = ctx.client("ssm")

    def body(value: str) -> str:
        return _template({**_handles(2), "Topic": {"Type": "AWS::SNS::Topic"},
                          "Param": {"Type": "AWS::SSM::Parameter",
                                    "Properties": {"Name": param_name, "Type": "String",
                                                   "Value": value}}})

    _create(ctx, name, body("v1"))
    before = {r["LogicalResourceId"]: r for r in _summaries(ctx, name)}
    assert ssm.get_parameter(Name=param_name)["Parameter"]["Value"] == "v1", (
        "the created parameter does not hold the template's v1 value"
    )

    cfn.update_stack(StackName=name, TemplateBody=body("v2"))
    status = _await(ctx, name, _UPDATE_TERMINAL)
    assert status == "UPDATE_COMPLETE", f"the update reached {status!r}, expected UPDATE_COMPLETE"

    listed = {r["LogicalResourceId"]: r for r in _summaries(ctx, name)}
    described = {r["LogicalResourceId"]: r for r in cfn.describe_stack_resources(
        StackName=name)["StackResources"]}
    want_status = {lid: ("UPDATE_COMPLETE" if lid == "Param" else "CREATE_COMPLETE") for lid in before}
    for view, rows in (("ListStackResources", listed), ("DescribeStackResources", described)):
        got_status = {lid: r["ResourceStatus"] for lid, r in rows.items()}
        assert got_status == want_status, (
            f"{view} statuses after the update are {got_status!r}, expected {want_status!r}: only "
            f"the modified resource transitions"
        )
        moved = sorted(lid for lid, r in rows.items()
                       if r["PhysicalResourceId"] != before[lid]["PhysicalResourceId"])
        assert moved == [], f"{view}: an in-place update replaced {moved!r}"
    assert listed["Param"]["PhysicalResourceId"] == param_name, (
        f"the parameter's physical id is {listed['Param']['PhysicalResourceId']!r}, expected its "
        f"declared name {param_name!r}"
    )
    value = ssm.get_parameter(Name=param_name)["Parameter"]["Value"]
    assert value == "v2", f"SSM serves {value!r} after the update, expected v2"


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
