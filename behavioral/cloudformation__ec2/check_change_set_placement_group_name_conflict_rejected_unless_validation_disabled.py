"""change-set-placement-group-name-conflict-rejected-unless-validation-disabled."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-set-placement-group-name-conflict-rejected-unless-validation-disabled"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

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

    Grade the error afterwards with expect_error; a success past the deadline fails.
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


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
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


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises on all but ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


# ---- Check-specific part. ----

_LOGICAL = "Spread"


def _template(group_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {_LOGICAL: {"Type": "AWS::EC2::PlacementGroup", "Properties": {
            "GroupName": group_name,
            "Strategy": "spread",
        }}},
        "Outputs": {"GroupRef": {"Value": {"Ref": _LOGICAL}}},
    })


def _change_set(ctx, cf, stack, template, **kw):
    """A CREATE change set for a new stack; its stack's delete is registered before the call.

    Returns ``(stack_id, change_set)`` once the change set reaches CREATE_COMPLETE or FAILED.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, stack, created.get("StackId")))
    resp = cf.create_change_set(
        StackName=stack, ChangeSetName="sim2real-pg", ChangeSetType="CREATE",
        TemplateBody=template, Tags=[{"Key": "sim2real", "Value": stack}], **kw,
    )
    created["StackId"] = resp["StackId"]
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else max(5.0, min(180.0, left - 120)))
    while True:
        change_set = cf.describe_change_set(ChangeSetName=resp["Id"])
        if change_set["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return resp["StackId"], change_set
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {change_set['Status']!r}")
        time.sleep(2)


def _validation_rows(cf, change_set_id):
    """``(logical id, type, name, status, mode, path)`` of each VALIDATION_ERROR event, sorted."""
    return sorted(
        (e.get("LogicalResourceId"), e.get("ResourceType"), e.get("ValidationName"),
         e.get("ValidationStatus"), e.get("ValidationFailureMode"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", ChangeSetName=change_set_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def _planned(change_set):
    return sorted(
        (c["ResourceChange"]["Action"], c["ResourceChange"]["LogicalResourceId"],
         c["ResourceChange"]["ResourceType"])
        for c in change_set.get("Changes", [])
    )


def _groups_named(ec2, name):
    groups = ec2.describe_placement_groups(
        Filters=[{"Name": "group-name", "Values": [name]}]
    )["PlacementGroups"]
    return [(g["GroupName"], g["Strategy"], g["State"]) for g in groups]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A change set naming an existing EC2 placement group fails pre-deployment validation.

    With DisableValidation the same change set is created with no validation error, and a free
    name passes validation, executes, and creates the group EC2 then reads back and removes.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    taken = ctx.unique_name("sim2real-xsvc-pg-taken-")
    free = ctx.unique_name("sim2real-xsvc-pg-free-")

    ec2.create_placement_group(
        GroupName=taken, Strategy="spread",
        TagSpecifications=[{"ResourceType": "placement-group",
                            "Tags": [{"Key": "sim2real", "Value": taken}]}],
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_placement_group(GroupName=taken),
                             "InvalidPlacementGroup.Unknown"))
    held = until(lambda: _groups_named(ec2, taken), bool)
    assert held == [(taken, "spread", "available")], f"own placement group reads {held!r}"

    want_plan = [("Add", _LOGICAL, "AWS::EC2::PlacementGroup")]

    # Default: validation runs and the change set fails on the existing name.
    _, refused = _change_set(ctx, cf, ctx.unique_name("sim2real-xsvc-pgv-"), _template(taken))
    assert refused["Status"] == "FAILED", f"conflicting change set ended {refused['Status']!r}"
    rows = until(lambda: _validation_rows(cf, refused["ChangeSetId"]), bool)
    want_rows = [(_LOGICAL, "AWS::EC2::PlacementGroup", "NAME_CONFLICT_VALIDATION", "FAILED",
                  "FAIL", f"/Resources/{_LOGICAL}")]
    assert rows == want_rows, f"validation rows {rows!r}, expected {want_rows!r}"

    # DisableValidation: the identical change set is created and plans the add.
    _, skipped = _change_set(ctx, cf, ctx.unique_name("sim2real-xsvc-pgn-"), _template(taken),
                             DisableValidation=True)
    assert skipped["Status"] == "CREATE_COMPLETE", (
        f"change set without validation ended {skipped['Status']!r}"
    )
    rows = _validation_rows(cf, skipped["ChangeSetId"])
    assert rows == [], f"validation rows with validation disabled: {rows!r}"
    assert _planned(skipped) == want_plan, f"planned changes {_planned(skipped)!r}"

    # Control: a name EC2 does not hold passes validation and the executed set creates it.
    stack_id, passed = _change_set(ctx, cf, ctx.unique_name("sim2real-xsvc-pgf-"),
                                   _template(free))
    assert passed["Status"] == "CREATE_COMPLETE", f"free-name change set {passed['Status']!r}"
    rows = _validation_rows(cf, passed["ChangeSetId"])
    assert rows == [], f"validation rows for a free name: {rows!r}"
    assert _planned(passed) == want_plan, f"planned changes {_planned(passed)!r}"
    cf.execute_change_set(ChangeSetName=passed["ChangeSetId"])
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"free-name stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    made = until(lambda: _groups_named(ec2, free), bool)
    assert made == [(free, "spread", "available")], f"stack's placement group reads {made!r}"
    ref = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"][0]["OutputValue"]
    assert ref == free, f"Ref {ref!r} != group name {free!r}"

    # The existing group is untouched by the refused and the unexecuted change sets.
    held = _groups_named(ec2, taken)
    assert held == [(taken, "spread", "available")], f"own placement group now {held!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: ec2.describe_placement_groups(GroupNames=[free]))
    unknown = ("InvalidPlacementGroup.Unknown", f"The Placement Group '{free}' is unknown.")
    expect_error(lambda: ec2.describe_placement_groups(GroupNames=[free]), *unknown)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
