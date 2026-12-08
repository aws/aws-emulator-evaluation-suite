"""deploy-route53profiles-profile-association-vpc-round-trip-priority-update-then-child-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53profiles-profile-association-vpc-round-trip-priority-update-then-child-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53profiles"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline, in seconds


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

    Grade the error afterwards with expect_not_found; a success past the deadline fails.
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


# The not-found message as AWS words it, with the id the read asked for written ``<id>``.
_ID_NOT_FOUND = '[RSLVR-05007] Can\'t find the resource with ID "<id>".'


def expect_not_found(fn, resource_id, message):
    """Assert ``fn()`` raises ResourceNotFoundException with ``message``, ``resource_id`` written ``<id>``.

    The compared text holds no per-run value, yet the message must still name the id that was read.
    """
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), (err.get("Message") or "").replace(resource_id, "<id>"))
        assert got == ("ResourceNotFoundException", message), (
            f"expected ('ResourceNotFoundException', {message!r}), got {got!r}"
        )
        return
    raise AssertionError(f"expected ResourceNotFoundException but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----


def _vpc_link_template(profile_name, link_name, priority, with_link=True):
    resources = {
        "Network": {"Type": "AWS::EC2::VPC", "Properties": {
            "CidrBlock": "10.71.0.0/16",
            "EnableDnsSupport": True,
            "EnableDnsHostnames": True,
        }},
        "DnsProfile": {"Type": "AWS::Route53Profiles::Profile", "Properties": {
            "Name": profile_name,
        }},
    }
    outputs = {
        "ProfileRef": {"Value": {"Ref": "DnsProfile"}},
        "NetworkRef": {"Value": {"Ref": "Network"}},
    }
    if with_link:
        resources["VpcLink"] = {"Type": "AWS::Route53Profiles::ProfileAssociation", "Properties": {
            "Name": link_name,
            "ProfileId": {"Ref": "DnsProfile"},
            "ResourceId": {"Ref": "Network"},
            "Priority": priority,
            "Tags": [{"Key": "sim2real-link", "Value": link_name}],
        }}
        outputs["LinkRef"] = {"Value": {"Ref": "VpcLink"}}
        outputs["LinkId"] = {"Value": {"Fn::GetAtt": ["VpcLink", "Id"]}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _links_on(r53p, vpc_id):
    rows = paginate(r53p, "list_profile_associations", "ProfileAssociations", ResourceId=vpc_id)
    return sorted((a["Id"], a["ProfileId"]) for a in rows)


def _link_view(r53p, link_id):
    link = r53p.get_profile_association(ProfileAssociationId=link_id)["ProfileAssociation"]
    keys = ("Id", "Name", "ProfileId", "ResourceId", "OwnerId", "Priority", "Status")
    return {k: link.get(k) for k in keys}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation profile association links the templated VPC and reads back through the API.

    Its priority changes in place on the same association, and an update dropping it disassociates
    the VPC while the profile still answers; deleting the stack removes the profile.
    """
    cf = ctx.client("cloudformation")
    r53p = ctx.client("route53profiles")
    stack = ctx.unique_name("sim2real-cfnr53p-vpca-")
    profile_name = ctx.unique_name("sim2real-cfnr53p-vp-")
    link_name = ctx.unique_name("sim2real-cfnr53p-vl-")

    stack_id = create_stack(ctx, cf, stack, _vpc_link_template(profile_name, link_name, 200))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    profile_id, vpc_id, link_id = out["ProfileRef"], out["NetworkRef"], out["LinkRef"]
    assert out["LinkId"] == link_id, f"GetAtt Id {out['LinkId']!r} differs from Ref {link_id!r}"

    # The Ref is the one association ListProfileAssociations reports for the templated VPC.
    listed = until(lambda: _links_on(r53p, vpc_id), bool)
    assert listed == [(link_id, profile_id)], (
        f"the VPC lists {len(listed)} association(s) {listed!r}, expected the Ref on the profile"
    )
    want = {"Id": link_id, "Name": link_name, "ProfileId": profile_id, "ResourceId": vpc_id,
            "OwnerId": ctx.account, "Priority": 200, "Status": "COMPLETE"}
    seen = until(lambda: _link_view(r53p, link_id),
                 lambda v: v["Status"] in ("COMPLETE", "FAILED"))
    assert seen == want, f"GetProfileAssociation reads {seen!r}, expected {want!r}"
    link_arn = (f"arn:{partition}:route53profiles:{ctx.region}:{ctx.account}"
                f":profile-association/{link_id}")
    link_tags = r53p.list_tags_for_resource(ResourceArn=link_arn)["Tags"]
    mine = {k: v for k, v in link_tags.items() if not k.startswith("aws:")}
    assert mine == {"sim2real": stack, "sim2real-link": link_name}, (
        f"association tags read {mine!r}"
    )

    # Priority is updatable without replacement: the same association id now reads 300.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_vpc_link_template(profile_name, link_name, 300))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"priority update ended {status!r}"
    assert stack_outputs(cf, stack_id)["LinkRef"] == link_id, "the priority update replaced it"
    seen = until(lambda: _link_view(r53p, link_id), lambda v: v["Priority"] == 300 and v["Status"] == "COMPLETE")
    assert seen == {**want, "Priority": 300}, f"after the update the association reads {seen!r}"

    # Child before parent: dropping only the association disassociates the VPC.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_vpc_link_template(profile_name, link_name, 300, with_link=False))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"association-removing update ended {status!r}"
    until_raises(lambda: r53p.get_profile_association(ProfileAssociationId=link_id))
    expect_not_found(lambda: r53p.get_profile_association(ProfileAssociationId=link_id),
                     link_id, _ID_NOT_FOUND)
    left = until(lambda: _links_on(r53p, vpc_id), lambda r: r == [])
    assert left == [], f"the VPC still lists association(s) {left!r}"
    parent = r53p.get_profile(ProfileId=profile_id)["Profile"]
    assert (parent["Id"], parent["Status"]) == (profile_id, "COMPLETE"), (
        f"the profile reads {parent.get('Id')!r}/{parent.get('Status')!r} after the child left"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: r53p.get_profile(ProfileId=profile_id))
    expect_not_found(lambda: r53p.get_profile(ProfileId=profile_id), profile_id, _ID_NOT_FOUND)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
