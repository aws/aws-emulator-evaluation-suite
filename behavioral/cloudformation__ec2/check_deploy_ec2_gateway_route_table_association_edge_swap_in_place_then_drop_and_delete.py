"""deploy-ec2-gateway-route-table-association-edge-swap-in-place-then-drop-and-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ec2-gateway-route-table-association-edge-swap-in-place-then-drop-and-delete"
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


def expect_error(fn, code, message, undo=None, mask=None):
    """Assert ``fn()`` raises exactly ``(code, message)``, the id ``mask`` read as ``<id>``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        if mask:
            text = text.replace(mask, "<id>")
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_VPC_CIDR = "10.73.0.0/16"
_ID_SHAPES = {
    "vpc": re.compile(r"vpc-[0-9a-f]{8}(?:[0-9a-f]{9})?"),
    "igw": re.compile(r"igw-[0-9a-f]{8}(?:[0-9a-f]{9})?"),
    "rtb": re.compile(r"rtb-[0-9a-f]{8}(?:[0-9a-f]{9})?"),
    "rtbassoc": re.compile(r"rtbassoc-[0-9a-f]{8}(?:[0-9a-f]{9})?"),
}


def shaped(kind, value):
    """``value`` once it matches the ``kind`` id shape in ``_ID_SHAPES``; anything else fails."""
    assert isinstance(value, str) and _ID_SHAPES[kind].fullmatch(value), (
        f"{kind} id has an unexpected shape: {value!r}"
    )
    return value


def _template(edge_table, with_edge=True):
    """A VPC with an attached internet gateway and two route tables; the edge association is
    declared on ``edge_table`` ("First" or "Second") unless ``with_edge`` is False."""
    resources = {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": _VPC_CIDR}},
        "Igw": {"Type": "AWS::EC2::InternetGateway"},
        "Attach": {"Type": "AWS::EC2::VPCGatewayAttachment", "Properties": {
            "VpcId": {"Ref": "Net"}, "InternetGatewayId": {"Ref": "Igw"}}},
        "First": {"Type": "AWS::EC2::RouteTable", "Properties": {"VpcId": {"Ref": "Net"}}},
        "Second": {"Type": "AWS::EC2::RouteTable", "Properties": {"VpcId": {"Ref": "Net"}}},
    }
    outputs = {
        "VpcId": {"Value": {"Ref": "Net"}},
        "IgwId": {"Value": {"Ref": "Igw"}},
        "FirstId": {"Value": {"Ref": "First"}},
        "SecondId": {"Value": {"Ref": "Second"}},
    }
    if with_edge:
        resources["Edge"] = {
            "Type": "AWS::EC2::GatewayRouteTableAssociation",
            "DependsOn": "Attach",
            "Properties": {"GatewayId": {"Ref": "Igw"}, "RouteTableId": {"Ref": edge_table}},
        }
        outputs["EdgeRef"] = {"Value": {"Ref": "Edge"}}
        outputs["EdgeAssociationId"] = {"Value": {"Fn::GetAtt": ["Edge", "AssociationId"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _gateway_edges(ec2, vpc_id, igw_id):
    """Every route-table association naming ``igw_id`` across the VPC's route tables, as
    (route table id, association id, state, main) tuples."""
    tables = paginate(ec2, "describe_route_tables", "RouteTables",
                      Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])
    return sorted(
        (a["RouteTableId"], a["RouteTableAssociationId"], a["AssociationState"]["State"], a["Main"])
        for t in tables for a in t.get("Associations", []) if a.get("GatewayId") == igw_id
    )


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CloudFormation gateway route table association edge-associates the internet gateway.

    EC2 lists the edge on the templated table, an in-place update moves it to the other table,
    dropping it leaves the gateway with no edge, and the stack delete removes the whole network.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-cfngrta-")

    stack_id = create_stack(ctx, cf, stack, _template("First"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    vpc_id, igw_id = shaped("vpc", out["VpcId"]), shaped("igw", out["IgwId"])
    first, second = shaped("rtb", out["FirstId"]), shaped("rtb", out["SecondId"])
    assert first != second, "the two route tables share one id"
    physical = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Edge")[
        "StackResourceDetail"]["PhysicalResourceId"]

    edges = until(ctx, lambda: _gateway_edges(ec2, vpc_id, igw_id), bool)
    assert len(edges) == 1, f"expected one edge association for the gateway, got {edges!r}"
    table, assoc_id, state, main = edges[0]
    shaped("rtbassoc", assoc_id)
    assert (table, state, main) == (first, "associated", False), (
        f"edge association reads {(table, state, main)!r}, expected the first table associated"
    )
    assert out["EdgeAssociationId"] == assoc_id, (
        f"GetAtt AssociationId {out['EdgeAssociationId']!r} != EC2 association {assoc_id!r}"
    )
    assert out["EdgeRef"] == physical, f"Ref {out['EdgeRef']!r} != physical id {physical!r}"
    # The type's primary identifier is GatewayId, so Ref and the physical id are the gateway's id.
    assert physical == igw_id, f"physical id {physical!r} != the gateway id {igw_id!r}"
    attached = [g["InternetGatewayId"] for g in paginate(
        ec2, "describe_internet_gateways", "InternetGateways",
        Filters=[{"Name": "attachment.vpc-id", "Values": [vpc_id]}])]
    assert attached == [out["EdgeRef"]], f"gateways attached to the VPC {attached!r} != Ref"

    # RouteTableId updates without interruption: the edge moves to the second table.
    cf.update_stack(StackName=stack_id, TemplateBody=_template("Second"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"route-table swap ended {status!r}"
    # The moved-off edge may linger as a "disassociated" record, as after the drop below.
    rows = until(ctx, lambda: _gateway_edges(ec2, vpc_id, igw_id),
                 lambda rows: [r[0] for r in rows if r[2] != "disassociated"] == [second])
    moved = [r for r in rows if r[2] != "disassociated"]
    new_assoc = shaped("rtbassoc", moved[0][1])
    assert moved == [(second, new_assoc, "associated", False)], f"after the swap: {rows!r}"
    after = stack_outputs(cf, stack_id)
    assert (after["EdgeAssociationId"], after["EdgeRef"]) == (new_assoc, igw_id), (
        f"after the swap GetAtt AssociationId {after['EdgeAssociationId']!r} and Ref "
        f"{after['EdgeRef']!r}, expected {new_assoc!r} and the gateway id"
    )

    # Dropping only the association removes the edge while the gateway stays attached.
    cf.update_stack(StackName=stack_id, TemplateBody=_template("Second", with_edge=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"edge-dropping update ended {status!r}"
    # A dropped edge may linger as a "disassociated" record; none may stay associated.
    gone = until(ctx, lambda: _gateway_edges(ec2, vpc_id, igw_id),
                 lambda rows: all(r[2] == "disassociated" for r in rows))
    live = [r for r in gone if r[2] != "disassociated"]
    assert live == [] and all(r[0] == second for r in gone), (
        f"the gateway still has an edge association after the drop: {gone!r}"
    )
    attachments = ec2.describe_internet_gateways(InternetGatewayIds=[igw_id])[
        "InternetGateways"][0]["Attachments"]
    assert attachments == [{"State": "available", "VpcId": vpc_id}], (
        f"gateway attachments after dropping the edge: {attachments!r}"
    )

    delete_stack(cf, stack_id)
    gone_table = ("InvalidRouteTableID.NotFound", "The routeTable ID '<id>' does not exist")
    for table_id in (first, second):
        until_raises(ctx, lambda t=table_id: ec2.describe_route_tables(RouteTableIds=[t]))
        expect_error(lambda t=table_id: ec2.describe_route_tables(RouteTableIds=[t]),
                     *gone_table, mask=table_id)
    gone_gateway = ("InvalidInternetGatewayID.NotFound",
                    "The internetGateway ID '<id>' does not exist")
    until_raises(ctx, lambda: ec2.describe_internet_gateways(InternetGatewayIds=[igw_id]))
    expect_error(lambda: ec2.describe_internet_gateways(InternetGatewayIds=[igw_id]),
                 *gone_gateway, mask=igw_id)
    gone_vpc = ("InvalidVpcID.NotFound", "The vpc ID '<id>' does not exist")
    until_raises(ctx, lambda: ec2.describe_vpcs(VpcIds=[vpc_id]))
    expect_error(lambda: ec2.describe_vpcs(VpcIds=[vpc_id]), *gone_vpc, mask=vpc_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
