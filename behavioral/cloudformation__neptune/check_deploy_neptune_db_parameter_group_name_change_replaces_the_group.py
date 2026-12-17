"""deploy-neptune-db-parameter-group-name-change-replaces-the-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-neptune-db-parameter-group-name-change-replaces-the-group"
GROUP = "deploy"
SERVICES = ["cloudformation", "neptune"]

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


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name>, its delete registered before the call.

    A stack AWS accepted is deleted even if the call itself raises.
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


# ---- Check-specific: the template, then run(). ----

_FAMILY = "neptune1.4"
_PARAM = "neptune_query_timeout"
_DESCRIPTION = "sim2real instance parameters replaced on rename"
_LOGICAL = "InstanceParams"


def _template(group_name: str, timeout_ms: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            _LOGICAL: {
                "Type": "AWS::Neptune::DBParameterGroup",
                "Properties": {
                    "Name": group_name,
                    "Family": _FAMILY,
                    "Description": _DESCRIPTION,
                    "Parameters": {_PARAM: timeout_ms},
                    "Tags": [{"Key": "sim2real-group", "Value": group_name}],
                },
            },
        },
        "Outputs": {"GroupRef": {"Value": {"Ref": _LOGICAL}}},
    })


def _planned_change(cf, stack_id: str, set_name: str, template: str) -> dict:
    """Create an UPDATE change set, wait until it is planned, and return its one ResourceChange."""
    cs_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName=set_name, ChangeSetType="UPDATE", TemplateBody=template,
    )["Id"]
    planned = until(lambda: cf.describe_change_set(ChangeSetName=cs_id),
                    lambda r: r["Status"] in ("CREATE_COMPLETE", "FAILED"), timeout_s=180.0)
    assert planned["Status"] == "CREATE_COMPLETE", (
        f"change set {set_name!r} ended {planned['Status']!r}"
    )
    changes = [c["ResourceChange"] for c in planned["Changes"]]
    assert len(changes) == 1, f"expected one planned resource change, got {changes!r}"
    return {"id": cs_id, "change": changes[0]}


def _plan(change: dict) -> dict:
    return {k: change.get(k) for k in
            ("Action", "LogicalResourceId", "PhysicalResourceId", "Replacement")}


def _targets(change: dict) -> set:
    return {(d["Target"]["Attribute"], d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
            for d in change["Details"]}


def _own_group_names(nep, *names: str) -> list:
    groups = paginate(nep, "describe_db_parameter_groups", "DBParameterGroups")
    return sorted(g["DBParameterGroupName"] for g in groups if g["DBParameterGroupName"] in names)


def _user_value(nep, group: str) -> dict:
    params = paginate(nep, "describe_db_parameters", "Parameters",
                      DBParameterGroupName=group, Source="user")
    return {p["ParameterName"]: p.get("ParameterValue") for p in params}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing Name on an AWS::Neptune::DBParameterGroup replaces it: a new group carries the
    parameters and the old one is deleted, while a Parameters change updates the group in place.
    """
    cf = ctx.client("cloudformation")
    nep = ctx.client("neptune")
    stack = ctx.unique_name("sim2real-nep-rename-")
    first = ctx.unique_name("sim2real-nep-rn-a-").lower()
    second = ctx.unique_name("sim2real-nep-rn-b-").lower()

    stack_id = create_stack(ctx, cf, stack, _template(first, "45000"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["GroupRef"] == first, (
        f"Ref of the group {stack_outputs(cf, stack_id)!r} does not name {first!r}"
    )
    listed = until(lambda: _own_group_names(nep, first, second), lambda r: r == [first])
    assert listed == [first], f"DescribeDBParameterGroups lists {listed!r}, expected {[first]!r}"
    created = _user_value(nep, first)
    assert created == {_PARAM: "45000"}, f"user parameters of {first!r} read {created!r}"

    # A Parameters change is planned in place and lands on the same group.
    tune = _planned_change(cf, stack_id, "sim2real-tune", _template(first, "60000"))
    change = tune["change"]
    got = _plan(change)
    want = {"Action": "Modify", "LogicalResourceId": _LOGICAL, "PhysicalResourceId": first,
            "Replacement": "False"}
    assert got == want, f"Parameters change planned as {got!r}, expected {want!r}"
    assert _targets(change) == {("Properties", "Parameters", "Never")}, (
        f"Parameters change targets {_targets(change)!r}"
    )
    cf.execute_change_set(ChangeSetName=tune["id"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"in-place update ended {status!r}"
    tuned = until(lambda: _user_value(nep, first), lambda r: r == {_PARAM: "60000"})
    assert tuned == {_PARAM: "60000"}, f"user parameters of {first!r} read {tuned!r}"

    # A Name change is planned as a replacement of the same logical resource.
    rename = _planned_change(cf, stack_id, "sim2real-rename", _template(second, "60000"))
    change = rename["change"]
    got = _plan(change)
    want = {"Action": "Modify", "LogicalResourceId": _LOGICAL, "PhysicalResourceId": first,
            "Replacement": "True"}
    assert got == want, f"Name change planned as {got!r}, expected {want!r}"
    assert ("Properties", "Name", "Always") in _targets(change), (
        f"Name change targets {_targets(change)!r}"
    )
    cf.execute_change_set(ChangeSetName=rename["id"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"rename ended {status!r}: {decisive_rows(stack_events(cf, stack_id), _LOGICAL)!r}"
    )

    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId=_LOGICAL
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == second, f"physical id after rename is {physical!r}, expected {second!r}"
    assert stack_outputs(cf, stack_id)["GroupRef"] == second, (
        f"Ref after rename {stack_outputs(cf, stack_id)!r} does not name {second!r}"
    )
    listed = until(lambda: _own_group_names(nep, first, second), lambda r: r == [second])
    assert listed == [second], f"after rename the groups listed are {listed!r}"
    replaced = nep.describe_db_parameter_groups(DBParameterGroupName=second)["DBParameterGroups"]
    got = [(g["DBParameterGroupFamily"], g["Description"]) for g in replaced]
    assert got == [(_FAMILY, _DESCRIPTION)], f"replacement group reads {got!r}"
    carried = _user_value(nep, second)
    assert carried == {_PARAM: "60000"}, f"user parameters of {second!r} read {carried!r}"
    first_gone = ("DBParameterGroupNotFound", f"DBParameterGroup not found: {first}")
    expect_error(lambda: nep.describe_db_parameter_groups(DBParameterGroupName=first), *first_gone)

    delete_stack(cf, stack_id)
    until_raises(lambda: nep.describe_db_parameter_groups(DBParameterGroupName=second))
    second_gone = ("DBParameterGroupNotFound", f"DBParameterGroup not found: {second}")
    expect_error(lambda: nep.describe_db_parameter_groups(DBParameterGroupName=second),
                 *second_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
