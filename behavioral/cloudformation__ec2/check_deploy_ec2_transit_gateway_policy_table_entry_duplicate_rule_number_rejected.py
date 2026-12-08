"""deploy-ec2-transit-gateway-policy-table-entry-duplicate-rule-number-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-ec2-transit-gateway-policy-table-entry-duplicate-rule-number-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


# ---- Check-specific: the template, then run(). ----

_TAKEN = "200"
_FREE = "210"
_STACK_BUDGET_S = 900.0  # a transit gateway takes minutes to become available


def _rule(number, target, destination):
    return {"Type": "AWS::EC2::TransitGatewayPolicyTableEntry", "Properties": {
        "TransitGatewayPolicyTableId": {"Ref": "Steering"},
        "PolicyRuleNumber": number,
        "PolicyRule": {"DestinationCidrBlock": destination, "Protocol": "17"},
        "TargetRouteTableId": {"Ref": target},
    }}


def _hub_template(label, second_number=None):
    """A hub with two route tables and a policy table holding rule 200; optionally a second rule."""
    tag = [{"Key": "sim2real-dup", "Value": label}]
    resources = {
        "Hub": {"Type": "AWS::EC2::TransitGateway", "Properties": {
            "Description": f"{label} duplicate-rule hub",
            "DefaultRouteTableAssociation": "disable",
            "DefaultRouteTablePropagation": "disable",
            "Tags": tag,
        }},
        "First": {"Type": "AWS::EC2::TransitGatewayRouteTable", "Properties": {
            "TransitGatewayId": {"Ref": "Hub"}, "Tags": tag}},
        "Second": {"Type": "AWS::EC2::TransitGatewayRouteTable", "Properties": {
            "TransitGatewayId": {"Ref": "Hub"}, "Tags": tag}},
        "Steering": {"Type": "AWS::EC2::TransitGatewayPolicyTable", "Properties": {
            "TransitGatewayId": {"Ref": "Hub"}, "Tags": tag}},
        "OriginalRule": _rule(_TAKEN, "First", "10.71.0.0/16"),
    }
    if second_number is not None:
        resources["ExtraRule"] = _rule(second_number, "Second", "10.72.0.0/16")
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources, "Outputs": {
        "PolicyTableId": {"Value": {"Ref": "Steering"}},
        "FirstId": {"Value": {"Ref": "First"}},
        "SecondId": {"Value": {"Ref": "Second"}},
    }})


def _rule_rows(ec2, table_id):
    rows = paginate(ec2, "get_transit_gateway_policy_table_entries",
                    "TransitGatewayPolicyTableEntries", TransitGatewayPolicyTableId=table_id)
    return sorted((r["PolicyRuleNumber"], r["TargetRouteTableId"],
                   r["PolicyRule"].get("DestinationCidrBlock"), r.get("State")) for r in rows)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second policy table entry reusing a taken rule number fails and its update rolls back.

    The original rule keeps its target and no second rule exists; the same entry with a free
    rule number then deploys beside it.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-cfnpbr-dup-")

    stack_id = create_stack(ctx, cf, stack, _hub_template(stack))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_BUDGET_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    table_id, first_id, second_id = out["PolicyTableId"], out["FirstId"], out["SecondId"]
    original = [(_TAKEN, first_id, "10.71.0.0/16", "active")]
    rows = until(lambda: _rule_rows(ec2, table_id), lambda r: r == original)
    assert rows == original, f"policy table rules {rows!r}, expected {original!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_hub_template(stack, _TAKEN))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_BUDGET_S)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"duplicate-number update ended {status!r}"
    reason = failed_reason(stack_events(cf, stack_id), "ExtraRule")
    # The entry's identifier is "<policy table id>|<rule number>", already held by OriginalRule.
    expected = f"{table_id}|{_TAKEN} already exists in stack {stack_id}"
    assert reason == expected, f"ExtraRule failure reason {reason!r}, expected {expected!r}"

    # Nothing changed: rule 200 still targets the first route table and is the only rule.
    rows = until(lambda: _rule_rows(ec2, table_id), lambda r: r == original)
    assert rows == original, f"after the rolled-back update the rules are {rows!r}"

    # Legal neighbour: the identical entry under a free rule number deploys beside the original.
    cf.update_stack(StackName=stack_id, TemplateBody=_hub_template(stack, _FREE))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_BUDGET_S)
    assert status == "UPDATE_COMPLETE", (
        f"free-number update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    both = original + [(_FREE, second_id, "10.72.0.0/16", "active")]
    rows = until(lambda: _rule_rows(ec2, table_id), lambda r: r == both)
    assert rows == both, f"after the free-number update the rules are {rows!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
