"""deploy-route53profiles-resource-association-rename-in-place-rejected-already-exists."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53profiles-resource-association-rename-in-place-rejected-already-exists"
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


_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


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

# The handler names the colliding association by its primary identifier: profile id, "-", ARN.
_COLLIDES = re.compile(r"with identifier '(?P<ident>[^']+)' already exists")


def _gone(rpr_id):
    return ("ResourceNotFoundException",
            f'[RSLVR-05200] Can\'t locate the Profile association with ID: "{rpr_id}".')


def _doc(profile_name, group_name, link_name):
    resources = {
        "Rules": {"Type": "AWS::Route53Resolver::FirewallRuleGroup", "Properties": {
            "Name": group_name,
        }},
        "Holder": {"Type": "AWS::Route53Profiles::Profile", "Properties": {
            "Name": profile_name,
        }},
    }
    outputs = {
        "HolderId": {"Value": {"Ref": "Holder"}},
        "RulesArn": {"Value": {"Fn::GetAtt": ["Rules", "Arn"]}},
    }
    if link_name is not None:
        resources["Member"] = {
            "Type": "AWS::Route53Profiles::ProfileResourceAssociation", "Properties": {
                "Name": link_name,
                "ProfileId": {"Ref": "Holder"},
                "ResourceArn": {"Fn::GetAtt": ["Rules", "Arn"]},
                "ResourceProperties": json.dumps({"priority": 310}),
            }}
        outputs["MemberId"] = {"Value": {"Ref": "Member"}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _members(r53p, profile_id):
    got = paginate(r53p, "list_profile_resource_associations", "ProfileResourceAssociations",
                   ProfileId=profile_id)
    return sorted((m["Id"], m["Name"], m["ResourceArn"], m["Status"]) for m in got)


def _update(cf, stack_id, body):
    cf.update_stack(StackName=stack_id, TemplateBody=body)
    return wait_stack(cf, stack_id, timeout_s=600.0)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Renaming a CloudFormation resource association in place fails AlreadyExists and rolls back.

    The replacement is created before the original is deleted and collides with it; the original
    stays, and removing it first lets the renamed association deploy.
    """
    cf = ctx.client("cloudformation")
    r53p = ctx.client("route53profiles")
    stack = ctx.unique_name("sim2real-cfnr53p-mrename-")
    profile_name = ctx.unique_name("sim2real-r53p-mp-")
    group_name = ctx.unique_name("sim2real-r53p-mg-")
    old_name = ctx.unique_name("sim2real-r53p-mold-")
    new_name = ctx.unique_name("sim2real-r53p-mnew-")

    stack_id = create_stack(ctx, cf, stack, _doc(profile_name, group_name, old_name))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    profile_id, group_arn, old_id = out["HolderId"], out["RulesArn"], out["MemberId"]
    assert profile_id.startswith("rp-"), f"profile Ref is not a profile id: {profile_id!r}"
    assert old_id.startswith("rpr-"), f"resource association Ref is not an id: {old_id!r}"
    assert group_arn.startswith("arn:"), f"rule group GetAtt Arn is not an ARN: {group_arn!r}"
    first = until(lambda: _members(r53p, profile_id), lambda r: [m[3] for m in r] == ["COMPLETE"])
    assert first == [(old_id, old_name, group_arn, "COMPLETE")], f"profile members {first!r}"

    # The rename alone: the replacement collides with the association it would replace.
    status = _update(cf, stack_id, _doc(profile_name, group_name, new_name))
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"in-place rename ended {status!r}"
    match = _HANDLER_REASON.match(failed_reason(stack_events(cf, stack_id), "Member",
                                                "UPDATE_FAILED") or "")
    assert match is not None and match["code"] == "AlreadyExists", (
        f"rename refusal {match.groupdict() if match else None!r}"
    )
    ident = _COLLIDES.search(match["message"])
    assert ident is not None and ident["ident"] == f"{profile_id}-{group_arn}", (
        f"the refusal names {ident['ident'] if ident else None!r}, not the profile and rule group"
    )

    # Nothing changed: the same association under the old name is the profile's only member.
    assert stack_outputs(cf, stack_id)["MemberId"] == old_id, "the rollback changed the Ref"
    kept = r53p.get_profile_resource_association(
        ProfileResourceAssociationId=old_id)["ProfileResourceAssociation"]
    assert (kept["Name"], kept["Status"]) == (old_name, "COMPLETE"), f"original reads {kept!r}"
    assert _members(r53p, profile_id) == first, "the rolled-back rename changed the profile members"

    # Restore: with the original removed first, the identical renamed association deploys.
    status = _update(cf, stack_id, _doc(profile_name, group_name, None))
    assert status == "UPDATE_COMPLETE", f"removing the association ended {status!r}"
    until(lambda: _members(r53p, profile_id), lambda r: r == [])
    until_raises(lambda: r53p.get_profile_resource_association(ProfileResourceAssociationId=old_id))
    expect_error(lambda: r53p.get_profile_resource_association(ProfileResourceAssociationId=old_id),
                 *_gone(old_id))
    status = _update(cf, stack_id, _doc(profile_name, group_name, new_name))
    assert status == "UPDATE_COMPLETE", (
        f"re-adding under the new name ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id), 'Member')!r}"
    )
    new_id = stack_outputs(cf, stack_id)["MemberId"]
    assert new_id.startswith("rpr-") and new_id != old_id, f"new member Ref {new_id!r}"
    final = until(lambda: _members(r53p, profile_id), lambda r: [m[3] for m in r] == ["COMPLETE"])
    assert final == [(new_id, new_name, group_arn, "COMPLETE")], f"profile members {final!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: r53p.get_profile_resource_association(ProfileResourceAssociationId=new_id))
    expect_error(lambda: r53p.get_profile_resource_association(ProfileResourceAssociationId=new_id),
                 *_gone(new_id))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
