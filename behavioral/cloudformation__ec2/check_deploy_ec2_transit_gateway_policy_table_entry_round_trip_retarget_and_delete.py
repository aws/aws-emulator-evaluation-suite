"""deploy-ec2-transit-gateway-policy-table-entry-round-trip-retarget-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ec2-transit-gateway-policy-table-entry-round-trip-retarget-and-delete"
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


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def until_raises(ctx, fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(ctx, fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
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

_RULE = "120"
_MATCH = {
    "SourceCidrBlock": "10.61.0.0/16",
    "DestinationCidrBlock": "10.62.4.0/24",
    "Protocol": "6",
    "DestinationPortRange": "8443",
}
_STACK_BUDGET_S = 900.0  # a transit gateway takes minutes to become available


def _pbr_template(label, target, with_entry=True):
    """A transit gateway with two route tables, a policy table and (optionally) one rule."""
    tag = [{"Key": "sim2real-pbr", "Value": label}]
    resources = {
        "Hub": {"Type": "AWS::EC2::TransitGateway", "Properties": {
            "Description": f"{label} policy-based routing hub",
            "DefaultRouteTableAssociation": "disable",
            "DefaultRouteTablePropagation": "disable",
            "Tags": tag,
        }},
        "InspectRoutes": {"Type": "AWS::EC2::TransitGatewayRouteTable", "Properties": {
            "TransitGatewayId": {"Ref": "Hub"}, "Tags": tag}},
        "BypassRoutes": {"Type": "AWS::EC2::TransitGatewayRouteTable", "Properties": {
            "TransitGatewayId": {"Ref": "Hub"}, "Tags": tag}},
        "Policies": {"Type": "AWS::EC2::TransitGatewayPolicyTable", "Properties": {
            "TransitGatewayId": {"Ref": "Hub"}, "Tags": tag}},
    }
    outputs = {
        "HubId": {"Value": {"Ref": "Hub"}},
        "InspectId": {"Value": {"Ref": "InspectRoutes"}},
        "BypassId": {"Value": {"Ref": "BypassRoutes"}},
        "PolicyTableId": {"Value": {"Ref": "Policies"}},
    }
    if with_entry:
        resources["SteerRule"] = {"Type": "AWS::EC2::TransitGatewayPolicyTableEntry", "Properties": {
            "TransitGatewayPolicyTableId": {"Ref": "Policies"},
            "PolicyRuleNumber": _RULE,
            "PolicyRule": dict(_MATCH),
            "TargetRouteTableId": {"Ref": target},
        }}
        outputs["RuleRef"] = {"Value": {"Ref": "SteerRule"}}
        outputs["RuleState"] = {"Value": {"Fn::GetAtt": ["SteerRule", "State"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _rules(ec2, table_id):
    return paginate(ec2, "get_transit_gateway_policy_table_entries",
                    "TransitGatewayPolicyTableEntries", TransitGatewayPolicyTableId=table_id)


def _rule_numbered(ec2, table_id, number):
    return [e for e in _rules(ec2, table_id) if e.get("PolicyRuleNumber") == number]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation transit gateway policy table entry reads back through EC2 with its rule.

    Retargeting it in place moves the same rule number to the other route table; dropping it from
    the template removes the rule while the policy table remains, and the stack delete removes both.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-cfnpbr-")

    stack_id = create_stack(ctx, cf, stack, _pbr_template(stack, "InspectRoutes"))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_BUDGET_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    table_id, inspect_id, bypass_id = out["PolicyTableId"], out["InspectId"], out["BypassId"]

    # The policy table found by its transit gateway, an independent list, is the one the rule names.
    tables = until(ctx,
        lambda: paginate(ec2, "describe_transit_gateway_policy_tables", "TransitGatewayPolicyTables",
                         Filters=[{"Name": "transit-gateway-id", "Values": [out["HubId"]]}]),
        lambda ts: len(ts) == 1 and ts[0]["State"] == "available",
    )
    assert [t["TransitGatewayPolicyTableId"] for t in tables] == [table_id], (
        f"policy tables of the hub: {tables!r}, expected only {table_id!r}"
    )

    # A port range the template leaves out reads back as the wildcard "*".
    want = {"PolicyRuleNumber": _RULE, "PolicyRule": dict(_MATCH, SourcePortRange="*"),
            "TargetRouteTableId": inspect_id, "State": "active"}
    listed = until(ctx, lambda: _rule_numbered(ec2, table_id, _RULE),
                   lambda rows: len(rows) == 1 and rows[0].get("State") == "active")
    assert listed == [want], f"rule {_RULE} reads {listed!r}, expected {[want]!r}"
    assert out["RuleState"] == "active", f"GetAtt State {out['RuleState']!r}, EC2 says active"
    assert out["RuleRef"] == f"{table_id}|{_RULE}", (
        f"Ref {out['RuleRef']!r}, expected the policy table id and rule number joined by '|'"
    )

    # TargetRouteTableId updates without interruption: the same rule number now targets the other table.
    cf.update_stack(StackName=stack_id, TemplateBody=_pbr_template(stack, "BypassRoutes"))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_BUDGET_S)
    assert status == "UPDATE_COMPLETE", f"retargeting update ended {status!r}"
    moved = until(ctx, lambda: _rule_numbered(ec2, table_id, _RULE),
                  lambda rows: [r.get("TargetRouteTableId") for r in rows] == [bypass_id])
    assert moved == [dict(want, TargetRouteTableId=bypass_id)], (
        f"after retargeting rule {_RULE} reads {moved!r}"
    )

    # Child before parent: dropping the entry removes the rule while its policy table still answers.
    cf.update_stack(StackName=stack_id, TemplateBody=_pbr_template(stack, "BypassRoutes", False))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_BUDGET_S)
    assert status == "UPDATE_COMPLETE", f"entry-removing update ended {status!r}"
    left = until(ctx, lambda: _rule_numbered(ec2, table_id, _RULE), lambda rows: rows == [])
    assert left == [], f"rule {_RULE} still listed after its removal: {left!r}"
    still = ec2.describe_transit_gateway_policy_tables(
        TransitGatewayPolicyTableIds=[table_id])["TransitGatewayPolicyTables"]
    assert [t["State"] for t in still] == ["available"], f"policy table after the update: {still!r}"

    delete_stack(cf, stack_id)
    describe = lambda: ec2.describe_transit_gateway_policy_tables(  # noqa: E731
        TransitGatewayPolicyTableIds=[table_id])
    until_raises(ctx, describe, timeout_s=180.0)
    not_found = ("InvalidTransitGatewayPolicyTableId.NotFound",
                 f"Transit Gateway Policy Table {table_id} was deleted or does not exist.")
    expect_error(describe, *not_found)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
