"""deploy-route53profiles-resource-association-profile-id-change-moves-it-to-the-other-profile."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53profiles-resource-association-profile-id-change-moves-it-to-the-other-profile"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53profiles"]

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


# ---- Check-specific: the template, then run(). ----

def _no_such(item_id):
    return ("ResourceNotFoundException",
            f'[RSLVR-05200] Can\'t locate the Profile association with ID: "{item_id}".')


def _two_profiles(left, right, group_name, link_name, target):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Left": {"Type": "AWS::Route53Profiles::Profile", "Properties": {"Name": left}},
            "Right": {"Type": "AWS::Route53Profiles::Profile", "Properties": {"Name": right}},
            "Group": {"Type": "AWS::Route53Resolver::FirewallRuleGroup", "Properties": {
                "Name": group_name,
            }},
            "Binding": {"Type": "AWS::Route53Profiles::ProfileResourceAssociation", "Properties": {
                "Name": link_name,
                "ProfileId": {"Ref": target},
                "ResourceArn": {"Fn::GetAtt": ["Group", "Arn"]},
                "ResourceProperties": json.dumps({"priority": 420}),
            }},
        },
        "Outputs": {
            "LeftId": {"Value": {"Ref": "Left"}},
            "RightId": {"Value": {"Ref": "Right"}},
            "GroupArn": {"Value": {"Fn::GetAtt": ["Group", "Arn"]}},
            "BindingId": {"Value": {"Ref": "Binding"}},
        },
    })


def _held_by(r53p, profile_id):
    rows = paginate(r53p, "list_profile_resource_associations", "ProfileResourceAssociations",
                    ProfileId=profile_id)
    return sorted((r["Id"], r["ProfileId"], r["ResourceArn"], r["Status"]) for r in rows)


def _replan(cf, stack_id, body):
    """The UPDATE change set's id and (logical id, action, replacement, targets) for each change."""
    cs_id = cf.create_change_set(StackName=stack_id, ChangeSetName="sim2real-move",
                                 ChangeSetType="UPDATE", TemplateBody=body)["Id"]
    desc = until(lambda: cf.describe_change_set(ChangeSetName=cs_id),
                 lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"), 120.0)
    assert desc["Status"] == "CREATE_COMPLETE", (
        f"change set {desc['Status']!r}: {desc.get('StatusReason')!r}"
    )
    found = []
    for c in desc["Changes"]:
        rc = c["ResourceChange"]
        found.append((rc["LogicalResourceId"], rc["Action"], rc.get("Replacement"),
                      sorted((d["Target"]["Attribute"], d["Target"].get("Name"),
                              d["Target"].get("RequiresRecreation"))
                             for d in rc.get("Details", []))))
    return cs_id, sorted(found)


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Pointing a CloudFormation resource association at another profile replaces it there.

    The first profile is left with no association, the second holds a new association id for the
    same rule group, and the old id answers ResourceNotFoundException.
    """
    cf = ctx.client("cloudformation")
    r53p = ctx.client("route53profiles")
    stack = ctx.unique_name("sim2real-cfnr53p-move-")
    left = ctx.unique_name("sim2real-r53p-left-")
    right = ctx.unique_name("sim2real-r53p-right-")
    group = ctx.unique_name("sim2real-r53p-grp-")
    link = ctx.unique_name("sim2real-r53p-bind-")

    stack_id = create_stack(ctx, cf, stack, _two_profiles(left, right, group, link, "Left"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    left_id, right_id, group_arn, old_id = (out["LeftId"], out["RightId"], out["GroupArn"],
                                            out["BindingId"])
    assert left_id.startswith("rp-") and right_id.startswith("rp-"), (
        f"profile Refs are not profile ids: {left_id!r}, {right_id!r}"
    )
    assert old_id.startswith("rpr-"), f"resource association Ref is not an id: {old_id!r}"
    assert group_arn.startswith("arn:"), f"rule group GetAtt Arn is not an ARN: {group_arn!r}"
    start = until(lambda: _held_by(r53p, left_id), lambda r: [x[3] for x in r] == ["COMPLETE"])
    assert start == [(old_id, left_id, group_arn, "COMPLETE")], f"first profile holds {start!r}"
    assert _held_by(r53p, right_id) == [], "the second profile holds an association before the move"

    cs_id, plan = _replan(cf, stack_id, _two_profiles(left, right, group, link, "Right"))
    assert plan == [("Binding", "Modify", "True", [("Properties", "ProfileId", "Always")])], (
        f"the move plans {plan!r}"
    )
    cf.execute_change_set(ChangeSetName=cs_id)
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"move ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Binding')!r}"
    )
    new_id = stack_outputs(cf, stack_id)["BindingId"]
    assert new_id.startswith("rpr-") and new_id != old_id, (
        f"association Ref after the move {new_id!r}, before {old_id!r}"
    )

    moved = until(lambda: _held_by(r53p, right_id), lambda r: [x[3] for x in r] == ["COMPLETE"])
    assert moved == [(new_id, right_id, group_arn, "COMPLETE")], f"second profile holds {moved!r}"
    emptied = until(lambda: _held_by(r53p, left_id), lambda r: r == [])
    assert emptied == [], f"first profile still holds {emptied!r}"
    until_raises(lambda: r53p.get_profile_resource_association(ProfileResourceAssociationId=old_id))
    expect_error(lambda: r53p.get_profile_resource_association(ProfileResourceAssociationId=old_id),
                 *_no_such(old_id))
    item = r53p.get_profile_resource_association(
        ProfileResourceAssociationId=new_id)["ProfileResourceAssociation"]
    assert (item["Name"], json.loads(item.get("ResourceProperties") or "null")) == (
        link, {"priority": 420}), f"the moved association reads {item!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: r53p.get_profile_resource_association(ProfileResourceAssociationId=new_id))
    expect_error(lambda: r53p.get_profile_resource_association(ProfileResourceAssociationId=new_id),
                 *_no_such(new_id))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
