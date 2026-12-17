"""deploy-executed-change-set-second-execute-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-executed-change-set-second-execute-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def _refusal(fn):
    """Call ``fn()`` and return its ``(code, message)``; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_ARN_HEAD = r"arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{12}"
_STACK_ARN = re.compile(rf"{_ARN_HEAD}:stack/[A-Za-z][A-Za-z0-9-]{{0,127}}/{_UUID}")
_CHANGE_SET_ARN = re.compile(rf"{_ARN_HEAD}:changeSet/add-second/{_UUID}")


def _template(*handles):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {h: {"Type": "AWS::CloudFormation::WaitConditionHandle"} for h in handles},
    })


def _logical_ids(cf, stack_id):
    rows = cf.describe_stack_resources(StackName=stack_id)["StackResources"]
    return sorted((r["LogicalResourceId"], r["ResourceStatus"]) for r in rows)


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ExecuteChangeSet on a change set that already ran is refused and the stack does not move.

    The first execution adds the new resource; the second is InvalidChangeSetStatus.
    """
    cf = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-xsvc-csrerun-")

    def budget():
        return max(60.0, min(600.0, (ctx.time_left() or 900.0) - 120.0))

    stack_id = create_stack(ctx, cf, stack, _template("First"))
    assert _STACK_ARN.fullmatch(stack_id), f"CreateStack StackId is not a stack ARN: {stack_id!r}"
    status = wait_stack(cf, stack_id, timeout_s=budget())
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    change_set_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName="add-second", ChangeSetType="UPDATE",
        TemplateBody=_template("First", "Second"),
    )["Id"]
    assert _CHANGE_SET_ARN.fullmatch(change_set_id), (
        f"CreateChangeSet Id is not a change set ARN: {change_set_id!r}"
    )
    deadline = time.monotonic() + budget()
    while True:
        described = cf.describe_change_set(ChangeSetName=change_set_id)
        if described["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {described['Status']!r}")
        time.sleep(2)
    assert (described["Status"], described["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"change set is {(described['Status'], described['ExecutionStatus'])!r}"
    )

    # Positive control: the first execution runs and adds Second.
    cf.execute_change_set(ChangeSetName=change_set_id)
    status = wait_stack(cf, stack_id, timeout_s=budget())
    assert status == "UPDATE_COMPLETE", f"executed change set left the stack {status!r}"
    after = _logical_ids(cf, stack_id)
    want = [("First", "CREATE_COMPLETE"), ("Second", "CREATE_COMPLETE")]
    assert after == want, f"resources after execution {after!r}, expected {want!r}"
    updated = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["LastUpdatedTime"]
    ran = cf.describe_change_set(ChangeSetName=change_set_id)["ExecutionStatus"]
    assert ran == "EXECUTE_COMPLETE", f"ExecutionStatus after the run {ran!r}"

    code, message = _refusal(lambda: cf.execute_change_set(ChangeSetName=change_set_id))
    # The message echoes the change set ARN; the ARN is masked by its shape.
    masked = _CHANGE_SET_ARN.sub("<change-set-arn>", message or "")
    got = (code, masked)
    assert got == ("InvalidChangeSetStatus",
                   "ChangeSet [<change-set-arn>] cannot be executed in its current "
                   "execution status of [EXECUTE_COMPLETE]"), (
        f"refusal of the second execute (code, masked message) {got!r}"
    )
    stack_now = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    got = (stack_now["StackStatus"], stack_now["LastUpdatedTime"], _logical_ids(cf, stack_id))
    assert got == ("UPDATE_COMPLETE", updated, want), f"the refused execute moved the stack: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
