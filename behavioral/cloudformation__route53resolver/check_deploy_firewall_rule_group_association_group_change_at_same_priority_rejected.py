"""deploy-firewall-rule-group-association-group-change-at-same-priority-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-firewall-rule-group-association-group-change-at-same-priority-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53resolver"]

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


def is_subsequence(want, rows):
    """True when ``want`` occurs in ``rows`` in order (gaps allowed)."""
    it = iter(rows)
    return all(w in it for w in want)


# ---- Check-specific: the template, then run(). ----

_TRACE_ID = re.compile(r'Trace Id: "[^"]*"')
_ASSOC_ID = re.compile(r"rslvr-frgassoc-[0-9a-f]+")
_GROUP_ID = re.compile(r"rslvr-frg-[0-9a-f]+")


def _template(names):
    """Two rule groups and one association whose group and priority come from parameters."""
    groups = {
        logical: {"Type": "AWS::Route53Resolver::FirewallRuleGroup", "Properties": {
            "Name": names[logical],
            "Tags": [{"Key": "sim2real-dns-fw-group", "Value": names[logical]}],
        }}
        for logical in ("GroupOne", "GroupTwo")
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {
            "VpcId": {"Type": "String"},
            "UseGroup": {"Type": "String", "AllowedValues": ["GroupOne", "GroupTwo"]},
            "Priority": {"Type": "Number"},
        },
        "Conditions": {"PickOne": {"Fn::Equals": [{"Ref": "UseGroup"}, "GroupOne"]}},
        "Resources": {
            **groups,
            "Association": {"Type": "AWS::Route53Resolver::FirewallRuleGroupAssociation",
                            "Properties": {
                "FirewallRuleGroupId": {"Fn::If": ["PickOne", {"Ref": "GroupOne"},
                                                   {"Ref": "GroupTwo"}]},
                "VpcId": {"Ref": "VpcId"},
                "Priority": {"Ref": "Priority"},
                "Name": names["Association"],
            }},
        },
        "Outputs": {
            "OneRef": {"Value": {"Ref": "GroupOne"}},
            "TwoRef": {"Value": {"Ref": "GroupTwo"}},
            "AssocRef": {"Value": {"Ref": "Association"}},
            "AssocArn": {"Value": {"Fn::GetAtt": ["Association", "Arn"]}},
        },
    })


def _params(vpc_id, group, priority):
    return [
        {"ParameterKey": "VpcId", "ParameterValue": vpc_id},
        {"ParameterKey": "UseGroup", "ParameterValue": group},
        {"ParameterKey": "Priority", "ParameterValue": str(priority)},
    ]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises unless the code is not-found."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_vpc(ctx, ec2):
    name = ctx.unique_name("sim2real-xsvc-frga-prio-vpc-")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.95.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": name}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return vpc_id


def _vpc_associations(r53r, vpc_id):
    """{association id: (rule group id, priority, name)} for every association on the VPC."""
    rows = paginate(r53r, "list_firewall_rule_group_associations",
                    "FirewallRuleGroupAssociations", VpcId=vpc_id)
    return {a["Id"]: (a["FirewallRuleGroupId"], a["Priority"], a["Name"]) for a in rows}


def _refusal(fn, undo):
    """The (code, message) ``fn()`` raises, its trace id masked; a success is undone, then fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), _TRACE_ID.sub('Trace Id: "<trace>"', err.get("Message", ""))
    undo(result)
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A rule-group change at an association's own priority fails: its replacement needs a free one.

    The stack rolls back to the old association untouched, the same association made directly is
    refused, and the group change with a free priority then replaces it.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    r53r = ctx.client("route53resolver")
    vpc_id = _own_vpc(ctx, ec2)
    names = {k: ctx.unique_name(f"sim2real-xsvc-frgp-{k.lower()}-")
             for k in ("GroupOne", "GroupTwo", "Association")}
    template = _template(names)

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-frgp-prio-"), template,
                            Parameters=_params(vpc_id, "GroupOne", 200))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    first = stack_outputs(cf, stack_id)
    old_id = first["AssocRef"]
    assert _ASSOC_ID.fullmatch(old_id), f"association Ref {old_id!r}"
    for key in ("OneRef", "TwoRef"):
        assert _GROUP_ID.fullmatch(first[key]), f"rule group {key} {first[key]!r}"
    kept = {old_id: (first["OneRef"], 200, names["Association"])}
    listed = until(lambda: _vpc_associations(r53r, vpc_id), bool)
    assert listed == kept, f"VPC associations {listed!r}, expected {kept!r}"

    # Break one thing: the replacement asks for the priority the old association still holds.
    cf.update_stack(StackName=stack_id, TemplateBody=template,
                    Parameters=_params(vpc_id, "GroupTwo", 200))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"same-priority group change ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id))!r}"
    )
    rows = decisive_rows(stack_events(cf, stack_id), "Association")
    refused = [("Association", "UPDATE_FAILED"), ("Association", "UPDATE_COMPLETE")]
    assert is_subsequence(refused, rows), f"Association events {rows!r} lack {refused!r}"

    # Nothing moved: the stack, the VPC and the second group all read as before the update.
    rolled = stack_outputs(cf, stack_id)
    assert rolled["AssocRef"] == old_id, f"association Ref after rollback {rolled['AssocRef']!r}"
    listed = until(lambda: _vpc_associations(r53r, vpc_id), lambda m: m == kept)
    assert listed == kept, f"VPC associations after rollback {listed!r}, expected {kept!r}"
    on_two = paginate(r53r, "list_firewall_rule_group_associations",
                      "FirewallRuleGroupAssociations", FirewallRuleGroupId=first["TwoRef"])
    assert on_two == [], f"GroupTwo holds associations after the rollback: {on_two!r}"
    assoc = r53r.get_firewall_rule_group_association(
        FirewallRuleGroupAssociationId=old_id)["FirewallRuleGroupAssociation"]
    seen = (assoc["FirewallRuleGroupId"], assoc["Priority"], assoc["Status"])
    assert seen == (first["OneRef"], 200, "COMPLETE"), (
        f"old association (FirewallRuleGroupId, Priority, Status) {seen!r}"
    )

    # The cause, at the service: the VPC refuses a second association at a priority already taken.
    err = _refusal(
        lambda: r53r.associate_firewall_rule_group(
            CreatorRequestId=ctx.unique_name("sim2real-xsvc-frgp-direct-"),
            FirewallRuleGroupId=first["TwoRef"], VpcId=vpc_id, Priority=200,
            Name=names["Association"]),
        lambda r: ctx.on_cleanup(lambda: r53r.disassociate_firewall_rule_group(
            FirewallRuleGroupAssociationId=r["FirewallRuleGroupAssociation"]["Id"])),
    )
    want_err = ("ValidationException",
                f'[RSLVR-02303] This priority is the same with another association: "{old_id}" . '
                'Try again with another priority number. Trace Id: "<trace>"')
    assert err == want_err, f"direct same-priority association refused {err!r}"
    on_two = paginate(r53r, "list_firewall_rule_group_associations",
                      "FirewallRuleGroupAssociations", FirewallRuleGroupId=first["TwoRef"])
    assert on_two == [], f"GroupTwo holds associations after the refusal: {on_two!r}"

    # Restore: the identical group change with a free priority replaces the association.
    cf.update_stack(StackName=stack_id, TemplateBody=template,
                    Parameters=_params(vpc_id, "GroupTwo", 300))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"group change at a free priority ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id))!r}"
    )
    new_id = stack_outputs(cf, stack_id)["AssocRef"]
    assert _ASSOC_ID.fullmatch(new_id) and new_id != old_id, (
        f"association Ref after the free-priority change {new_id!r}, before {old_id!r}"
    )
    moved = {new_id: (first["TwoRef"], 300, names["Association"])}
    listed = until(lambda: _vpc_associations(r53r, vpc_id), lambda m: m == moved)
    assert listed == moved, f"VPC associations after the change {listed!r}, expected {moved!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
