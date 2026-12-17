"""deploy-firewall-rule-group-association-rule-group-change-replaces-association."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-firewall-rule-group-association-rule-group-change-replaces-association"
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
    name = ctx.unique_name("sim2real-xsvc-frga-swap-vpc-")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.94.0.0/16",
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


def _read_error(fn):
    """The (code, message) a read raises, its trace id masked; a successful read fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), _TRACE_ID.sub('Trace Id: "<trace>"', err.get("Message", ""))
    raise AssertionError(f"expected the read to fail, it answered {result!r}")


def _not_found(resource_id):
    return ("ResourceNotFoundException",
            f'[RSLVR-02025] Can’t find the resource with ID "{resource_id}". Trace Id: "<trace>"')


@tags("axis:happy-path", "cap:c4", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing a stack association's FirewallRuleGroupId replaces it rather than updating in place.

    The VPC then holds one new association on the other group; the old id answers not found.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    r53r = ctx.client("route53resolver")
    vpc_id = _own_vpc(ctx, ec2)
    names = {k: ctx.unique_name(f"sim2real-xsvc-frga-{k.lower()}-")
             for k in ("GroupOne", "GroupTwo", "Association")}
    template = _template(names)

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-frga-swap-"), template,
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
    listed = until(lambda: _vpc_associations(r53r, vpc_id), bool)
    want = {old_id: (first["OneRef"], 200, names["Association"])}
    assert listed == want, f"VPC associations {listed!r}, expected {want!r}"
    assoc = r53r.get_firewall_rule_group_association(
        FirewallRuleGroupAssociationId=old_id)["FirewallRuleGroupAssociation"]
    assert (first["AssocArn"], assoc["VpcId"]) == (assoc["Arn"], vpc_id), (
        f"GetAtt Arn {first['AssocArn']!r}, service (Arn, VpcId) "
        f"{(assoc['Arn'], assoc['VpcId'])!r}"
    )

    # The replacement is created before the old association goes, so it takes a free priority.
    cf.update_stack(StackName=stack_id, TemplateBody=template,
                    Parameters=_params(vpc_id, "GroupTwo", 300))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"group change ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    rows = decisive_rows(stack_events(cf, stack_id), "Association")
    replaced = [("Association", "CREATE_COMPLETE"), ("Association", "UPDATE_COMPLETE"),
                ("Association", "DELETE_COMPLETE")]
    assert is_subsequence(replaced, rows), f"Association events {rows!r} lack {replaced!r}"
    second = stack_outputs(cf, stack_id)
    new_id = second["AssocRef"]
    assert _ASSOC_ID.fullmatch(new_id) and new_id != old_id, (
        f"association Ref after the group change {new_id!r}, before {old_id!r}"
    )
    assert second["OneRef"] == first["OneRef"], (
        f"GroupOne Ref moved from {first['OneRef']!r} to {second['OneRef']!r}"
    )
    assert _GROUP_ID.fullmatch(second["TwoRef"]), f"rule group TwoRef {second['TwoRef']!r}"
    want = {new_id: (second["TwoRef"], 300, names["Association"])}
    listed = until(lambda: _vpc_associations(r53r, vpc_id), lambda m: m == want)
    assert listed == want, f"VPC associations {listed!r}, expected {want!r}"
    err = _read_error(lambda: r53r.get_firewall_rule_group_association(
        FirewallRuleGroupAssociationId=old_id))
    assert err == _not_found(old_id), f"replaced association read {err!r}"
    moved = r53r.get_firewall_rule_group_association(
        FirewallRuleGroupAssociationId=new_id)["FirewallRuleGroupAssociation"]
    seen = (second["AssocArn"], moved["FirewallRuleGroupId"], moved["VpcId"])
    assert seen == (moved["Arn"], second["TwoRef"], vpc_id), (
        f"new association (GetAtt Arn, FirewallRuleGroupId, VpcId) {seen!r}, "
        f"service Arn {moved['Arn']!r}"
    )

    delete_stack(cf, stack_id)
    left = until(lambda: _vpc_associations(r53r, vpc_id), lambda m: m == {})
    assert left == {}, f"VPC associations after the stack delete {left!r}"
    err = _read_error(lambda: r53r.get_firewall_rule_group_association(
        FirewallRuleGroupAssociationId=new_id))
    assert err == _not_found(new_id), f"deleted association read {err!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
