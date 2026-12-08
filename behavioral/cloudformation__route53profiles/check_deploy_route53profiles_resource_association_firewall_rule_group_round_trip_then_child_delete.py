"""deploy-route53profiles-resource-association-firewall-rule-group-round-trip-then-child-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53profiles-resource-association-firewall-rule-group-round-trip-then-child-delete"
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


# Not-found messages as AWS words them, with the id the read asked for written ``<id>``.
_ID_NOT_FOUND = '[RSLVR-05007] Can\'t find the resource with ID "<id>".'
_LINK_NOT_LOCATED = '[RSLVR-05200] Can\'t locate the Profile association with ID: "<id>".'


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


def _rule_group_link_template(profile_name, group_name, link_name, priority, with_link=True):
    resources = {
        "BlockList": {"Type": "AWS::Route53Resolver::FirewallRuleGroup", "Properties": {
            "Name": group_name,
        }},
        "DnsProfile": {"Type": "AWS::Route53Profiles::Profile", "Properties": {
            "Name": profile_name,
        }},
    }
    outputs = {
        "ProfileRef": {"Value": {"Ref": "DnsProfile"}},
        "GroupArn": {"Value": {"Fn::GetAtt": ["BlockList", "Arn"]}},
    }
    if with_link:
        resources["GroupLink"] = {
            "Type": "AWS::Route53Profiles::ProfileResourceAssociation", "Properties": {
                "Name": link_name,
                "ProfileId": {"Ref": "DnsProfile"},
                "ResourceArn": {"Fn::GetAtt": ["BlockList", "Arn"]},
                "ResourceProperties": json.dumps({"priority": priority}),
            }}
        outputs["LinkRef"] = {"Value": {"Ref": "GroupLink"}}
        outputs["LinkType"] = {"Value": {"Fn::GetAtt": ["GroupLink", "ResourceType"]}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _links_of(r53p, profile_id):
    rows = paginate(r53p, "list_profile_resource_associations", "ProfileResourceAssociations",
                    ProfileId=profile_id)
    return sorted((a["Id"], a["ResourceArn"]) for a in rows)


def _link_view(r53p, link_id):
    link = r53p.get_profile_resource_association(
        ProfileResourceAssociationId=link_id)["ProfileResourceAssociation"]
    view = {k: link.get(k) for k in ("Id", "Name", "ProfileId", "ResourceArn", "ResourceType",
                                     "OwnerId", "Status")}
    view["ResourceProperties"] = json.loads(link.get("ResourceProperties") or "null")
    return view


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation profile resource association attaches the templated DNS Firewall rule group.

    It reads back with its type and priority, the priority changes in place, and an update dropping
    it detaches the rule group while the profile still answers.
    """
    cf = ctx.client("cloudformation")
    r53p = ctx.client("route53profiles")
    stack = ctx.unique_name("sim2real-cfnr53p-fwa-")
    profile_name = ctx.unique_name("sim2real-cfnr53p-fp-")
    group_name = ctx.unique_name("sim2real-cfnr53p-fg-")
    link_name = ctx.unique_name("sim2real-cfnr53p-fl-")

    def body(priority, with_link=True):
        return _rule_group_link_template(profile_name, group_name, link_name, priority, with_link)

    stack_id = create_stack(ctx, cf, stack, body(105))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    profile_id, group_arn, link_id = out["ProfileRef"], out["GroupArn"], out["LinkRef"]
    assert out["LinkType"] == "FIREWALL_RULE_GROUP", f"GetAtt ResourceType {out['LinkType']!r}"

    # The Ref is the one resource association ListProfileResourceAssociations reports.
    listed = until(lambda: _links_of(r53p, profile_id), bool)
    assert listed == [(link_id, group_arn)], (
        f"the profile lists {len(listed)} resource association(s) {listed!r}, expected the Ref"
    )
    want = {"Id": link_id, "Name": link_name, "ProfileId": profile_id, "ResourceArn": group_arn,
            "ResourceType": "FIREWALL_RULE_GROUP", "OwnerId": ctx.account, "Status": "COMPLETE",
            "ResourceProperties": {"priority": 105}}
    seen = until(lambda: _link_view(r53p, link_id),
                 lambda v: v["Status"] in ("COMPLETE", "FAILED"))
    assert seen == want, f"GetProfileResourceAssociation reads {seen!r}, expected {want!r}"

    # ResourceProperties updates without replacement: the same association carries priority 205.
    cf.update_stack(StackName=stack_id, TemplateBody=body(205))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"priority update ended {status!r}"
    assert stack_outputs(cf, stack_id)["LinkRef"] == link_id, "the priority update replaced it"
    seen = until(lambda: _link_view(r53p, link_id),
                 lambda v: v["ResourceProperties"] == {"priority": 205} and v["Status"] == "COMPLETE")
    assert seen == {**want, "ResourceProperties": {"priority": 205}}, (
        f"after the update the resource association reads {seen!r}"
    )

    # Child before parent: dropping only the association detaches the rule group.
    cf.update_stack(StackName=stack_id, TemplateBody=body(205, with_link=False))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"association-removing update ended {status!r}"
    until_raises(lambda: r53p.get_profile_resource_association(
        ProfileResourceAssociationId=link_id))
    expect_not_found(lambda: r53p.get_profile_resource_association(
        ProfileResourceAssociationId=link_id), link_id, _LINK_NOT_LOCATED)
    left = until(lambda: _links_of(r53p, profile_id), lambda r: r == [])
    assert left == [], f"the profile still lists resource association(s) {left!r}"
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
