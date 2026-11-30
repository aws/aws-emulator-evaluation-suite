"""cfn-topstacks-reused-stack-name-lists-the-new-generation-while-the-old-id-keeps-its-rows."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-topstacks-reused-stack-name-lists-the-new-generation-while-the-old-id-keeps-its-rows"
GROUP = "stack-resource-inventory"
SERVICES = ["cloudformation"]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After a stack is deleted and its name reused, ListStackResources by name reports only the new
    stack's resources, while the deleted stack's StackId still lists its own resources DELETE_COMPLETE,
    so a per-name tally never mixes the two generations.
    """
    name = ctx.unique_name("sim2real-scn-topstk-")
    old = {**_handles(3, "Old"), "OldTopic": {"Type": "AWS::SNS::Topic"}}
    new = {**_handles(2, "New"), "NewLogs": {"Type": "AWS::Logs::LogGroup",
                                             "Properties": {"RetentionInDays": 1}}}

    old_id = _create(ctx, name, _template(old))
    _delete_stack(ctx, name)
    new_id = _create(ctx, name, _template(new))
    assert new_id != old_id, "the recreated stack must get a fresh StackId"

    def view(handle: str) -> dict:
        return {r["LogicalResourceId"]: (r["ResourceType"], r["ResourceStatus"])
                for r in _summaries(ctx, handle)}

    want_new = {lid: (spec["Type"], "CREATE_COMPLETE") for lid, spec in new.items()}
    by_name = view(name)
    assert by_name == want_new, (
        f"ListStackResources by the reused name returned {by_name!r}, expected only the new "
        f"stack's {want_new!r}"
    )
    by_new_id = view(new_id)
    assert by_new_id == want_new, (
        f"ListStackResources by the new StackId returned {by_new_id!r}, expected {want_new!r}"
    )
    want_old = {lid: (spec["Type"], "DELETE_COMPLETE") for lid, spec in old.items()}
    by_old_id = view(old_id)
    assert by_old_id == want_old, (
        f"ListStackResources by the deleted StackId returned {by_old_id!r}, expected the old "
        f"generation's {want_old!r}"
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
