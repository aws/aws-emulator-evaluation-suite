"""deploy-route53profiles-profile-association-name-change-replaces-it-delete-first."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53profiles-profile-association-name-change-replaces-it-delete-first"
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

def _absent(assoc_id):
    text = f'[RSLVR-05007] Can\'t find the resource with ID "{assoc_id}".'
    return "ResourceNotFoundException", text


def _estate(profile_name, assoc_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {
                "CidrBlock": "10.84.0.0/20", "EnableDnsSupport": True, "EnableDnsHostnames": True,
            }},
            "Prof": {"Type": "AWS::Route53Profiles::Profile", "Properties": {
                "Name": profile_name,
            }},
            "Attach": {"Type": "AWS::Route53Profiles::ProfileAssociation", "Properties": {
                "Name": assoc_name,
                "ProfileId": {"Ref": "Prof"},
                "ResourceId": {"Ref": "Vpc"},
            }},
        },
        "Outputs": {
            "VpcId": {"Value": {"Ref": "Vpc"}},
            "ProfId": {"Value": {"Ref": "Prof"}},
            "AttachId": {"Value": {"Ref": "Attach"}},
        },
    })


def _plan(cf, stack_id, body):
    """An UPDATE change set's id and its (logical id, action, replacement, targets) rows, sorted."""
    cs_id = cf.create_change_set(StackName=stack_id, ChangeSetName="sim2real-relabel",
                                 ChangeSetType="UPDATE", TemplateBody=body)["Id"]
    done = until(lambda: cf.describe_change_set(ChangeSetName=cs_id),
                 lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"), 120.0)
    assert done["Status"] == "CREATE_COMPLETE", (
        f"change set ended {done['Status']!r}: {done.get('StatusReason')!r}"
    )
    rows = []
    for item in done["Changes"]:
        rc = item["ResourceChange"]
        rows.append((rc["LogicalResourceId"], rc["Action"], rc.get("Replacement"),
                     sorted((d["Target"]["Attribute"], d["Target"].get("Name"),
                             d["Target"].get("RequiresRecreation"))
                            for d in rc.get("Details", []))))
    return cs_id, sorted(rows)


def _on_vpc(r53p, vpc_id):
    found = paginate(r53p, "list_profile_associations", "ProfileAssociations", ResourceId=vpc_id)
    return sorted((a["Id"], a["Name"], a["ProfileId"], a["Status"]) for a in found)


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Renaming a CloudFormation profile association replaces it with a new association on the VPC.

    The old association's delete completes before its replacement is created, the VPC ends with
    only the new association, and the old id answers ResourceNotFoundException.
    """
    cf = ctx.client("cloudformation")
    r53p = ctx.client("route53profiles")
    stack = ctx.unique_name("sim2real-cfnr53p-arename-")
    profile_name = ctx.unique_name("sim2real-r53p-ap-")
    old_name = ctx.unique_name("sim2real-r53p-aold-")
    new_name = ctx.unique_name("sim2real-r53p-anew-")

    stack_id = create_stack(ctx, cf, stack, _estate(profile_name, old_name))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    vpc_id, profile_id, old_id = out["VpcId"], out["ProfId"], out["AttachId"]
    assert profile_id.startswith("rp-"), f"profile Ref is not a profile id: {profile_id!r}"
    assert vpc_id.startswith("vpc-"), f"VPC Ref is not a VPC id: {vpc_id!r}"
    assert old_id.startswith("rpassoc-"), f"association Ref is not an association id: {old_id!r}"
    first = until(lambda: _on_vpc(r53p, vpc_id), lambda r: [x[3] for x in r] == ["COMPLETE"], 300.0)
    assert first == [(old_id, old_name, profile_id, "COMPLETE")], f"VPC associations {first!r}"

    cs_id, plan = _plan(cf, stack_id, _estate(profile_name, new_name))
    assert plan == [("Attach", "Modify", "True", [("Properties", "Name", "Always")])], (
        f"the association rename plans {plan!r}"
    )
    cf.execute_change_set(ChangeSetName=cs_id)
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", (
        f"rename ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Attach')!r}"
    )
    new_id = stack_outputs(cf, stack_id)["AttachId"]
    assert new_id.startswith("rpassoc-") and new_id != old_id, (
        f"association Ref after the rename {new_id!r}, before {old_id!r}"
    )

    # Delete first: the old physical id's DELETE_COMPLETE precedes the replacement's create.
    rows = [(e.get("PhysicalResourceId"), e["ResourceStatus"])
            for e in stack_events(cf, stack_id) if e["LogicalResourceId"] == "Attach"]
    deleted = [i for i, r in enumerate(rows) if r == (old_id, "DELETE_COMPLETE")]
    created = [i for i, r in enumerate(rows) if r == (new_id, "UPDATE_COMPLETE")]
    assert len(deleted) == 1 and len(created) == 1 and deleted[0] < created[0], (
        f"association events (physical id, status) oldest first: {rows!r}"
    )

    later = until(lambda: r53p.get_profile_association(
        ProfileAssociationId=new_id)["ProfileAssociation"], lambda a: a["Status"] == "COMPLETE")
    view = {k: later.get(k) for k in ("Id", "Name", "ProfileId", "ResourceId", "Status")}
    assert view == {"Id": new_id, "Name": new_name, "ProfileId": profile_id, "ResourceId": vpc_id,
                    "Status": "COMPLETE"}, f"GetProfileAssociation of the replacement {view!r}"
    until_raises(lambda: r53p.get_profile_association(ProfileAssociationId=old_id))
    expect_error(lambda: r53p.get_profile_association(ProfileAssociationId=old_id),
                 *_absent(old_id))
    settled = until(lambda: _on_vpc(r53p, vpc_id), lambda r: [x[0] for x in r] == [new_id])
    assert settled == [(new_id, new_name, profile_id, "COMPLETE")], f"VPC associations {settled!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: r53p.get_profile_association(ProfileAssociationId=new_id))
    expect_error(lambda: r53p.get_profile_association(ProfileAssociationId=new_id),
                 *_absent(new_id))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
