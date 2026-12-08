"""deploy-ec2-transit-gateway-connect-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-ec2-transit-gateway-connect-round-trip-then-child-and-stack-delete"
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


# ---- Check-specific: the template, then run(). ----

_STACK_BUDGET_S = 1200.0  # a transit gateway and its VPC attachment each take minutes


def _gre_template(label, zone, with_connect=True):
    """A VPC attached to a transit gateway, and a GRE Connect attachment riding on that attachment."""
    tag = [{"Key": "sim2real-gre", "Value": label}]
    resources = {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.81.0.0/16", "Tags": tag}},
        "Lan": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.81.8.0/28", "AvailabilityZone": zone,
            "Tags": tag}},
        "Core": {"Type": "AWS::EC2::TransitGateway", "Properties": {
            "Description": f"{label} connect core", "Tags": tag}},
        "Transport": {"Type": "AWS::EC2::TransitGatewayVpcAttachment", "Properties": {
            "TransitGatewayId": {"Ref": "Core"}, "VpcId": {"Ref": "Net"},
            "SubnetIds": [{"Ref": "Lan"}], "Tags": tag}},
    }
    outputs = {
        "CoreId": {"Value": {"Ref": "Core"}},
        "TransportId": {"Value": {"Ref": "Transport"}},
    }
    if with_connect:
        resources["Tunnel"] = {"Type": "AWS::EC2::TransitGatewayConnect", "Properties": {
            "TransportTransitGatewayAttachmentId": {"Ref": "Transport"},
            "Options": {"Protocol": "gre"},
            "Tags": [{"Key": "sim2real-tunnel", "Value": label}],
        }}
        outputs.update({
            "TunnelRef": {"Value": {"Ref": "Tunnel"}},
            "TunnelAttachmentId": {"Value": {"Fn::GetAtt": ["Tunnel", "TransitGatewayAttachmentId"]}},
            "TunnelCoreId": {"Value": {"Fn::GetAtt": ["Tunnel", "TransitGatewayId"]}},
            "TunnelState": {"Value": {"Fn::GetAtt": ["Tunnel", "State"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _connect_attachments(ec2, core_id):
    """Connect-type attachments of the transit gateway, from the generic attachment list."""
    rows = paginate(ec2, "describe_transit_gateway_attachments", "TransitGatewayAttachments",
                    Filters=[{"Name": "transit-gateway-id", "Values": [core_id]},
                             {"Name": "resource-type", "Values": ["connect"]}])
    return sorted((r["TransitGatewayAttachmentId"], r["ResourceId"], r["State"]) for r in rows)


def _connect(ec2, attachment_id):
    rows = paginate(ec2, "describe_transit_gateway_connects", "TransitGatewayConnects",
                    TransitGatewayAttachmentIds=[attachment_id])
    assert len(rows) == 1, f"DescribeTransitGatewayConnects({attachment_id!r}) returned {rows!r}"
    return rows[0]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation GRE Connect attachment reads back through EC2 on its VPC transport.

    Its Ref, GetAtts, options and tags match EC2; an update dropping it deletes the Connect while
    the transport attachment stays available, and the stack delete removes the transport too.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-cfngre-")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the Region reports no available availability zone"

    stack_id = create_stack(ctx, cf, stack, _gre_template(stack, zones[0]))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_BUDGET_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    core_id, transport_id, tunnel_id = out["CoreId"], out["TransportId"], out["TunnelRef"]

    # Ref against the generic attachment list of the gateway: one connect, riding on the transport.
    listed = until(ctx, lambda: _connect_attachments(ec2, core_id),
                   lambda rows: [r[2] for r in rows] == ["available"])
    assert listed == [(tunnel_id, transport_id, "available")], (
        f"connect attachments of the gateway {listed!r}, Ref {tunnel_id!r}"
    )
    connect = _connect(ec2, tunnel_id)
    got = {k: connect.get(k) for k in ("TransitGatewayAttachmentId",
                                       "TransportTransitGatewayAttachmentId", "TransitGatewayId",
                                       "State", "Options")}
    want = {"TransitGatewayAttachmentId": tunnel_id,
            "TransportTransitGatewayAttachmentId": transport_id,
            "TransitGatewayId": core_id, "State": "available", "Options": {"Protocol": "gre"}}
    assert got == want, f"DescribeTransitGatewayConnects reads {got!r}, expected {want!r}"
    tags_read = {t["Key"]: t["Value"] for t in connect.get("Tags", [])
                 if not t["Key"].startswith("aws:")}
    assert tags_read == {"sim2real": stack, "sim2real-tunnel": stack}, f"connect tags {tags_read!r}"
    gets = (out["TunnelAttachmentId"], out["TunnelCoreId"], out["TunnelState"])
    assert gets == (tunnel_id, core_id, "available"), f"GetAtt values {gets!r}"

    # Child before parent: dropping the Connect deletes it; the transport it rode on stays available.
    cf.update_stack(StackName=stack_id, TemplateBody=_gre_template(stack, zones[0], False))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_BUDGET_S)
    assert status == "UPDATE_COMPLETE", f"connect-removing update ended {status!r}"
    dropped = until(ctx, lambda: _connect(ec2, tunnel_id)["State"], lambda s: s == "deleted")
    assert dropped == "deleted", f"dropped Connect reads {dropped!r}"
    transport = ec2.describe_transit_gateway_vpc_attachments(
        TransitGatewayAttachmentIds=[transport_id])["TransitGatewayVpcAttachments"]
    assert [a["State"] for a in transport] == ["available"], f"transport after update {transport!r}"

    delete_stack(cf, stack_id)
    gone = until(ctx, lambda: ec2.describe_transit_gateway_vpc_attachments(
        TransitGatewayAttachmentIds=[transport_id])["TransitGatewayVpcAttachments"],
        lambda rows: [a["State"] for a in rows] == ["deleted"], timeout_s=180.0)
    assert [a["State"] for a in gone] == ["deleted"], f"transport after stack delete {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
