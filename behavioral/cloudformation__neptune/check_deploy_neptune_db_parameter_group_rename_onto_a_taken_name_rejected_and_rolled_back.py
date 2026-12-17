"""deploy-neptune-db-parameter-group-rename-onto-a-taken-name-rejected-and-rolled-back."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-neptune-db-parameter-group-rename-onto-a-taken-name-rejected-and-rolled-back"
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
_PARAM = "neptune_result_cache"
_STACK_DESCRIPTION = "sim2real stack-managed instance parameters"
_HELD_DESCRIPTION = "sim2real instance parameters held outside the stack"
_LOGICAL = "ManagedParams"


def _template(group_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            _LOGICAL: {
                "Type": "AWS::Neptune::DBParameterGroup",
                "Properties": {
                    "Name": group_name,
                    "Family": _FAMILY,
                    "Description": _STACK_DESCRIPTION,
                    "Parameters": {_PARAM: "1"},
                },
            },
        },
        "Outputs": {"GroupRef": {"Value": {"Ref": _LOGICAL}}},
    })


def _physical(cf, stack_id: str) -> str:
    return cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId=_LOGICAL
    )["StackResourceDetail"]["PhysicalResourceId"]


def _group(nep, name: str) -> tuple:
    """(family, description, user parameters) of one DB parameter group."""
    g = nep.describe_db_parameter_groups(DBParameterGroupName=name)["DBParameterGroups"][0]
    params = paginate(nep, "describe_db_parameters", "Parameters",
                      DBParameterGroupName=name, Source="user")
    return (g["DBParameterGroupFamily"], g["Description"],
            {p["ParameterName"]: p.get("ParameterValue") for p in params})


def _drop_group(nep, name: str) -> None:
    try:
        nep.delete_db_parameter_group(DBParameterGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBParameterGroupNotFound":
            raise


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Renaming an AWS::Neptune::DBParameterGroup onto a name another group holds fails and rolls
    back to the original group (DBParameterGroupAlreadyExists); once the name is free it lands.
    """
    cf = ctx.client("cloudformation")
    nep = ctx.client("neptune")
    stack = ctx.unique_name("sim2real-nep-taken-")
    original = ctx.unique_name("sim2real-nep-tk-own-").lower()
    taken = ctx.unique_name("sim2real-nep-tk-held-").lower()

    nep.create_db_parameter_group(
        DBParameterGroupName=taken, DBParameterGroupFamily=_FAMILY,
        Description=_HELD_DESCRIPTION, Tags=[{"Key": "sim2real", "Value": taken}],
    )
    ctx.on_cleanup(lambda: _drop_group(nep, taken))
    held = _group(nep, taken)
    assert held == (_FAMILY, _HELD_DESCRIPTION, {}), f"the held group reads {held!r}"

    stack_id = create_stack(ctx, cf, stack, _template(original))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert _physical(cf, stack_id) == original, f"stack group is {_physical(cf, stack_id)!r}"
    managed = _group(nep, original)
    assert managed == (_FAMILY, _STACK_DESCRIPTION, {_PARAM: "1"}), f"stack group reads {managed!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(taken))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    events = stack_events(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"rename onto a taken name ended {status!r}: {decisive_rows(events, _LOGICAL)!r}"
    )
    rows = decisive_rows(events, _LOGICAL)
    assert (_LOGICAL, "UPDATE_FAILED") in rows, f"the group's decisive rows are {rows!r}"
    # The group's failure reason names the held name and the already-exists refusal.
    reasons = [e.get("ResourceStatusReason") or "" for e in events
               if e["LogicalResourceId"] == _LOGICAL and e["ResourceStatus"] == "UPDATE_FAILED"]
    assert len(reasons) == 1, f"expected one UPDATE_FAILED reason, got {reasons!r}"
    assert taken in reasons[0] and "already exists" in reasons[0], (
        f"UPDATE_FAILED reason {reasons[0]!r} does not name the taken group {taken!r}"
    )
    # The replacement is the create Neptune itself refuses for a name another group holds.
    taken_refusal = ("DBParameterGroupAlreadyExists", f"Parameter group {taken} already exists")
    expect_error(
        lambda: nep.create_db_parameter_group(
            DBParameterGroupName=taken, DBParameterGroupFamily=_FAMILY,
            Description=_STACK_DESCRIPTION, Tags=[{"Key": "sim2real", "Value": taken}],
        ),
        *taken_refusal,
    )

    # Nothing moved: the stack still owns the original group, and the held group is untouched.
    assert _physical(cf, stack_id) == original, (
        f"after rollback the stack group is {_physical(cf, stack_id)!r}, expected {original!r}"
    )
    still = _group(nep, original)
    assert still == (_FAMILY, _STACK_DESCRIPTION, {_PARAM: "1"}), f"original reads {still!r}"
    untouched = _group(nep, taken)
    assert untouched == (_FAMILY, _HELD_DESCRIPTION, {}), f"held group reads {untouched!r}"

    # Free the name, then the identical rename replaces the group.
    nep.delete_db_parameter_group(DBParameterGroupName=taken)
    until_raises(lambda: nep.describe_db_parameter_groups(DBParameterGroupName=taken))
    cf.update_stack(StackName=stack_id, TemplateBody=_template(taken))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"rename onto the freed name ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id), _LOGICAL)!r}"
    )
    assert _physical(cf, stack_id) == taken, f"stack group is {_physical(cf, stack_id)!r}"
    assert stack_outputs(cf, stack_id)["GroupRef"] == taken, (
        f"Ref after rename {stack_outputs(cf, stack_id)!r} does not name {taken!r}"
    )
    renamed = _group(nep, taken)
    assert renamed == (_FAMILY, _STACK_DESCRIPTION, {_PARAM: "1"}), f"renamed reads {renamed!r}"
    until_raises(lambda: nep.describe_db_parameter_groups(DBParameterGroupName=original))
    original_gone = ("DBParameterGroupNotFound", f"DBParameterGroup not found: {original}")
    expect_error(lambda: nep.describe_db_parameter_groups(DBParameterGroupName=original),
                 *original_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
