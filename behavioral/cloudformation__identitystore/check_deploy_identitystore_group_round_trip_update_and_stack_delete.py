"""deploy-identitystore-group-round-trip-update-and-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-identitystore-group-round-trip-update-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "identitystore"]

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


# ---- Check-specific: the identity store, the template, then run(). ----

_GROUP_GONE = ("ResourceNotFoundException", "Group not found")


_UUID = r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
# Bare identifiers as the identitystore model's IdentityStoreId and ResourceId patterns allow.
_STORE_ID = re.compile(r"d-[0-9a-f]{10}|" + _UUID)
_RESOURCE_ID = re.compile(r"(?:[0-9a-f]{10}-)?" + _UUID)


def _shaped(label, value, pattern):
    """Assert ``value`` is a string matching ``pattern`` in full; the message names only the label."""
    assert isinstance(value, str) and pattern.fullmatch(value), (
        f"{label} is not shaped like {pattern.pattern!r}"
    )


def _instance_row(sso, arn):
    rows = [i for i in paginate(sso, "list_instances", "Instances") if i["InstanceArn"] == arn]
    return rows[0] if rows else None


_SSO_ROLE = "AWSServiceRoleForSSO"


def _role_present(iam):
    try:
        iam.get_role(RoleName=_SSO_ROLE)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return False
        raise
    return True


def _drop_instance(sso, iam, arn, role_was_present):
    """Delete the account instance this check made and wait until ListInstances no longer has it.

    Deleting the instance also deletes the service-linked role it created, in the background;
    that is waited out too, so the account is left as found and the next CreateInstance succeeds.
    """
    try:
        sso.delete_instance(InstanceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    until(lambda: _instance_row(sso, arn), lambda row: row is None, timeout_s=300.0)
    if not role_was_present:
        until(lambda: _role_present(iam), lambda present: not present, timeout_s=300.0)


def _identity_store(ctx):
    """The identity store of this account's IAM Identity Center instance.

    The instance is an account singleton: one already present is used and kept; otherwise the
    check creates an account instance and deletes it at cleanup, restoring the prior state.
    """
    sso = ctx.client("sso-admin")
    iam = ctx.client("iam")
    present = paginate(sso, "list_instances", "Instances")
    if present:
        arn = present[0]["InstanceArn"]
    else:
        role_was_present = _role_present(iam)
        name = ctx.unique_name("sim2real-xsvc-idc-")
        arn = sso.create_instance(Name=name, Tags=[{"Key": "sim2real", "Value": name}])[
            "InstanceArn"]
        ctx.on_cleanup(lambda a=arn, had=role_was_present: _drop_instance(sso, iam, a, had))
    row = until(lambda: _instance_row(sso, arn),
                lambda r: r is not None and r.get("Status") == "ACTIVE"
                and bool(r.get("IdentityStoreId")), timeout_s=240.0)
    return row["IdentityStoreId"]


def _template(store_id, display_name, description):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Team": {"Type": "AWS::IdentityStore::Group", "Properties": {
            "IdentityStoreId": store_id,
            "DisplayName": display_name,
            "Description": description,
        }}},
        "Outputs": {
            "TeamRef": {"Value": {"Ref": "Team"}},
            "TeamGroupId": {"Value": {"Fn::GetAtt": ["Team", "GroupId"]}},
        },
    })


def _listed_ids(idstore, store_id):
    return [g["GroupId"] for g in paginate(idstore, "list_groups", "Groups",
                                           IdentityStoreId=store_id)]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control",
      "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """A CloudFormation identity store group reads back through Identity Store, updates in place.

    Ref, GetAtt, the ARN and every property match DescribeGroup; a Description update keeps the
    same group with a higher Revision, and deleting the stack removes the group.
    """
    cf = ctx.client("cloudformation")
    idstore = ctx.client("identitystore")
    store_id = _identity_store(ctx)
    _shaped("the identity store id", store_id, _STORE_ID)
    stack = ctx.unique_name("sim2real-xsvc-cfnidsgrp-")
    display_name = ctx.unique_name("sim2real-xsvc-team-")
    first_note = "Platform engineers on call"
    second_note = "Platform engineers on call, second rotation"

    stack_id = create_stack(ctx, cf, stack, _template(store_id, display_name, first_note))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    group_id = out["TeamGroupId"]
    _shaped("GetAtt GroupId", group_id, _RESOURCE_ID)

    # Ref is "<GroupId>|<IdentityStoreId>" and is the resource's physical id.
    assert out["TeamRef"] == f"{group_id}|{store_id}", (
        f"Ref {out['TeamRef']!r} is not GetAtt GroupId {group_id!r} joined to the store id"
    )
    physical = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Team")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert physical == out["TeamRef"], f"PhysicalResourceId {physical!r} != Ref {out['TeamRef']!r}"

    # GetAtt GroupId against reads keyed by something else: the display name and the full listing.
    resolved = idstore.get_group_id(
        IdentityStoreId=store_id,
        AlternateIdentifier={"UniqueAttribute": {"AttributePath": "displayName",
                                                 "AttributeValue": display_name}},
    )["GroupId"]
    assert resolved == group_id, f"GetGroupId by display name {resolved!r} != GetAtt {group_id!r}"
    listed = until(lambda: _listed_ids(idstore, store_id), lambda ids: group_id in ids)
    assert listed.count(group_id) == 1, f"ListGroups holds the group {listed.count(group_id)} times"

    described = idstore.describe_group(IdentityStoreId=store_id, GroupId=group_id)
    got = {k: described.get(k) for k in ("GroupId", "IdentityStoreId", "DisplayName",
                                          "Description", "GroupArn")}
    want = {"GroupId": group_id, "IdentityStoreId": store_id, "DisplayName": display_name,
            "Description": first_note,
            "GroupArn": f"arn:{partition}:identitystore:::group/{group_id}"}
    assert got == want, f"DescribeGroup read {got!r}, expected {want!r}"
    first_revision = int(described["Revision"])

    # Description updates with no interruption: same group, new value, a later revision.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(store_id, display_name, second_note))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"description update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["TeamGroupId"] == group_id, (
        f"the update replaced the group: GetAtt now {stack_outputs(cf, stack_id)!r}"
    )
    updated = idstore.describe_group(IdentityStoreId=store_id, GroupId=group_id)
    assert (updated.get("DisplayName"), updated.get("Description")) == (display_name, second_note), (
        f"after the update DescribeGroup reads {updated.get('DisplayName')!r}, "
        f"{updated.get('Description')!r}"
    )
    assert int(updated["Revision"]) > first_revision, (
        f"Revision {updated['Revision']!r} did not advance past {first_revision!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: idstore.describe_group(IdentityStoreId=store_id, GroupId=group_id))
    expect_error(lambda: idstore.describe_group(IdentityStoreId=store_id, GroupId=group_id),
                 *_GROUP_GONE)
    remaining = until(lambda: _listed_ids(idstore, store_id), lambda ids: group_id not in ids)
    assert group_id not in remaining, f"ListGroups still lists the group: {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
