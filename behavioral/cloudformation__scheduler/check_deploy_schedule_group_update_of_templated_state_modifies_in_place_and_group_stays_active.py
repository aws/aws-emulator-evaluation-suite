"""deploy-schedule-group-update-of-templated-state-modifies-in-place-and-group-stays-active."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-schedule-group-update-of-templated-state-modifies-in-place-and-group-stays-active"
GROUP = "deploy"
SERVICES = ["cloudformation", "scheduler"]

# ---- CloudFormation helpers ----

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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with _refusal; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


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


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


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


# ---- Check-specific: the template, then run(). ----


def _refusal(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {result!r}")


def _template(group: str, state: str) -> str:
    """One ScheduleGroup with the read-only State set to ``state``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Lane": {"Type": "AWS::Scheduler::ScheduleGroup", "Properties": {
            "Name": group, "State": state,
        }}},
        "Outputs": {"LaneState": {"Value": {"Fn::GetAtt": ["Lane", "State"]}}},
    })


def _settled_change_set(cf, change_set_id: str) -> dict:
    """DescribeChangeSet polled every 2 s until CREATE_COMPLETE or FAILED."""
    deadline = time.monotonic() + 120
    while True:
        described = cf.describe_change_set(ChangeSetName=change_set_id)
        if described["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {described['Status']!r} after 120 s")
        time.sleep(2)


def _view(group_desc: dict) -> tuple:
    """State and both dates of a group: what a State-only update must leave unchanged."""
    return (group_desc["State"], group_desc["CreationDate"], group_desc["LastModificationDate"])


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing only a ScheduleGroup's templated read-only State is an in-place Modify that never
    recreates; the update completes and the same group stays ACTIVE with its dates untouched.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-scheduler-schedulegroup.html
    """
    cf = ctx.client("cloudformation")
    sch = ctx.client("scheduler")
    stack = ctx.unique_name("sim2real-xsvc-sgup-")
    group = ctx.unique_name("sim2real-xsvc-sgup-g-")

    stack_id = create_stack(ctx, cf, stack, _template(group, "ACTIVE"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    before = sch.get_schedule_group(Name=group)
    assert before["State"] == "ACTIVE", f"the deployed group is {before['State']!r}"

    change_set_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName="claim-deleting", ChangeSetType="UPDATE",
        TemplateBody=_template(group, "DELETING"),
    )["Id"]
    planned = _settled_change_set(cf, change_set_id)
    assert planned["Status"] == "CREATE_COMPLETE", (
        f"change set ended {planned['Status']!r}: {planned.get('StatusReason')!r}"
    )
    changes = [
        (c["ResourceChange"]["Action"], c["ResourceChange"]["LogicalResourceId"],
         c["ResourceChange"]["Replacement"],
         [(d["Target"]["Attribute"], d["Target"].get("Name"), d["Target"]["RequiresRecreation"])
          for d in c["ResourceChange"]["Details"]])
        for c in planned["Changes"]
    ]
    want = [("Modify", "Lane", "False", [("Properties", "State", "Never")])]
    assert changes == want, f"planned changes {changes!r}, expected {want!r}"

    cf.execute_change_set(ChangeSetName=change_set_id)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Lane')!r}"
    )
    after = sch.get_schedule_group(Name=group)
    assert _view(after) == _view(before), (
        f"after the update the group reads {_view(after)!r}, before it read {_view(before)!r}"
    )
    assert after["Arn"] == before["Arn"], "the update changed the group's Arn"
    assert stack_outputs(cf, stack_id) == {"LaneState": "ACTIVE"}, (
        f"GetAtt State after the update: {stack_outputs(cf, stack_id)!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: sch.get_schedule_group(Name=group))
    gone = _refusal(lambda: sch.get_schedule_group(Name=group))
    assert gone == ("ResourceNotFoundException", f"Schedule group {group} does not exist."), (
        f"the read answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
