"""deploy-cfn-ec2-transit-gateway-network-function-attachment-read-back-then-stack-delete."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-ec2-transit-gateway-network-function-attachment-read-back-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 1200.0  # a gateway load balancer, its endpoint service and a transit gateway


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


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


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


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete.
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
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first."""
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


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


# ---- The network function attachment and the endpoint service it connects to. ----

_CREATE_WAIT_S = 1500.0
_SETTLING = frozenset({"pending", "pendingAcceptance", "modifying"})
_ENDED = frozenset({"deleted", "failed", "rejected"})
_CONN_SETTLING = frozenset({"pending", "pendingAcceptance"})
_CONN_ENDED = frozenset({"deleted", "rejected", "failed", "expired"})


def _first_zone(ec2):
    """The first available Availability Zone of the Region, as (name, id)."""
    zones = sorted(
        (z["ZoneName"], z["ZoneId"]) for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}],
        )["AvailabilityZones"]
    )
    assert zones, "the Region reports no available Availability Zone"
    return zones[0]


def _template(label, zone):
    """A GWLB endpoint service in its own VPC and a transit gateway joined by the attachment."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "InspectionVpc": {"Type": "AWS::EC2::VPC", "Properties": {
                "CidrBlock": "10.117.0.0/16"}},
            "ApplianceSubnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "InspectionVpc"}, "CidrBlock": "10.117.8.0/24",
                "AvailabilityZone": zone}},
            "ApplianceLb": {"Type": "AWS::ElasticLoadBalancingV2::LoadBalancer", "Properties": {
                "Type": "gateway", "Subnets": [{"Ref": "ApplianceSubnet"}]}},
            "ApplianceService": {"Type": "AWS::EC2::VPCEndpointService", "Properties": {
                "GatewayLoadBalancerArns": [{"Ref": "ApplianceLb"}],
                "AcceptanceRequired": False}},
            "Hub": {"Type": "AWS::EC2::TransitGateway", "Properties": {
                "Description": f"{label} hub"}},
            "Inspection": {
                "Type": "AWS::EC2::TransitGatewayNetworkFunctionAttachment",
                "Properties": {
                    "TransitGatewayId": {"Ref": "Hub"},
                    "ServiceName": {"Fn::Sub":
                                    "com.amazonaws.vpce.${AWS::Region}.${ApplianceService}"},
                    "AvailabilityZones": [zone],
                    "Tags": [{"Key": "sim2real-nfa", "Value": label}],
                }},
        },
        "Outputs": {
            "AttachmentRef": {"Value": {"Ref": "Inspection"}},
            "AttachmentId": {"Value": {"Fn::GetAtt": ["Inspection", "TransitGatewayAttachmentId"]}},
            "AttachmentResourceId": {"Value": {"Fn::GetAtt": ["Inspection", "ResourceId"]}},
            "HubId": {"Value": {"Ref": "Hub"}},
            "ServiceId": {"Value": {"Ref": "ApplianceService"}},
        },
    })


def _nf_attachments(ec2, hub):
    """Every network function attachment EC2 lists on transit gateway ``hub``, every page."""
    rows, token = [], None
    while True:
        kw = {"Filters": [{"Name": "transit-gateway-id", "Values": [hub]}]}
        if token:
            kw["NextToken"] = token
        page = ec2.describe_transit_gateway_network_function_attachments(**kw)
        rows.extend(page.get("TransitGatewayNetworkFunctionAttachments", []))
        token = page.get("NextToken")
        if not token:
            return rows


def _nf_attachment_states(ec2, attachment):
    """``(id, state)`` of each network function attachment EC2 returns for the id ``attachment``."""
    page = ec2.describe_transit_gateway_network_function_attachments(
        TransitGatewayAttachmentIds=[attachment])
    return [(r["TransitGatewayAttachmentId"], r["State"])
            for r in page["TransitGatewayNetworkFunctionAttachments"]]


def _endpoint_connections(ec2, service_id):
    """Every endpoint connection the endpoint service ``service_id`` reports, every page."""
    return paginate(ec2, "describe_vpc_endpoint_connections", "VpcEndpointConnections",
                    Filters=[{"Name": "service-id", "Values": [service_id]}])


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's transit gateway network function attachment reads back through EC2 as templated.

    EC2 lists it on the stack's hub, available, naming the endpoint service, Availability Zone and
    tags; the endpoint service sees its connection; after the stack delete it reads as deleted.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-cfnnfa-rt-")
    zone, zone_id = _first_zone(ec2)

    stack_id = create_stack(ctx, cf, stack, _template(stack, zone))
    status = wait_stack(cf, stack_id, timeout_s=_CREATE_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    attachment, hub, service_id = out["AttachmentRef"], out["HubId"], out["ServiceId"]
    assert re.fullmatch(r"tgw-[0-9a-f]{17}", hub), f"Ref Hub is not a transit gateway id: {hub!r}"
    assert re.fullmatch(r"vpce-svc-[0-9a-f]{17}", service_id), (
        f"Ref ApplianceService is not an endpoint service id: {service_id!r}"
    )
    service_name = f"com.amazonaws.vpce.{ctx.region}.{service_id}"
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Inspection"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == attachment, f"physical id {physical!r} differs from Ref {attachment!r}"
    assert re.fullmatch(r"tgw-attach-[0-9a-f]{17}", attachment), (
        f"Ref is not a transit gateway attachment id: {attachment!r}"
    )
    assert (out["AttachmentId"], out["AttachmentResourceId"]) == (attachment, service_name), (
        f"GetAtt TransitGatewayAttachmentId/ResourceId read "
        f"{(out['AttachmentId'], out['AttachmentResourceId'])!r}"
    )

    # The independent read: EC2's own listing for the hub, never a read by the Ref alone.
    # The stack completes while the auto-accepted connection may still be pending; poll it settled.
    rows = until(lambda: _nf_attachments(ec2, hub),
                 lambda rs: bool(rs) and all(r["State"] not in _SETTLING for r in rs),
                 timeout_s=900.0)
    assert [r["TransitGatewayAttachmentId"] for r in rows] == [attachment], (
        f"the hub lists {[r['TransitGatewayAttachmentId'] for r in rows]!r}, "
        f"expected only the stack's attachment"
    )
    row = rows[0]
    view = {k: row.get(k) for k in ("TransitGatewayId", "TransitGatewayOwnerId", "ResourceId",
                                    "AvailabilityZones", "AvailabilityZoneIds", "State")}
    want = {"TransitGatewayId": hub, "TransitGatewayOwnerId": ctx.account,
            "ResourceId": service_name, "AvailabilityZones": [zone],
            "AvailabilityZoneIds": [zone_id], "State": "available"}
    assert view == want, f"EC2 reads the attachment as {view!r}, expected {want!r}"
    got_tags = {t["Key"]: t["Value"] for t in row.get("Tags", [])}
    assert got_tags.get("sim2real-nfa") == stack and got_tags.get("sim2real") == stack, (
        f"attachment tags {sorted(got_tags.items())!r} lack the template and stack tags"
    )

    generic = ec2.describe_transit_gateway_attachments(
        TransitGatewayAttachmentIds=[attachment]
    )["TransitGatewayAttachments"]
    gview = [(g["TransitGatewayId"], g["ResourceType"], g.get("ResourceId"), g["State"])
             for g in generic]
    assert gview == [(hub, "network-function", service_name, "available")], (
        f"DescribeTransitGatewayAttachments reads {gview!r}"
    )

    # The endpoint service owner's side: the attachment's endpoint connection, auto-accepted.
    conns = until(lambda: _endpoint_connections(ec2, service_id),
                  lambda cs: bool(cs) and all(c["VpcEndpointState"] not in _CONN_SETTLING
                                              for c in cs),
                  timeout_s=600.0)
    states = sorted(c["VpcEndpointState"] for c in conns)
    assert states == ["available"], f"endpoint connection states on the service: {states!r}"

    delete_stack(cf, stack_id)
    # The read by the attachment's own id: the deleted attachment reports its terminal state.
    gone = until(lambda: _nf_attachment_states(ec2, attachment),
                 lambda rs: bool(rs) and all(st in _ENDED for _, st in rs), timeout_s=600.0)
    assert gone == [(attachment, "deleted")], (
        f"after the stack delete the attachment reads as "
        f"{[(a[:11], st) for a, st in gone]!r}, expected one row in state 'deleted'"
    )
    left = until(lambda: _endpoint_connections(ec2, service_id),
                 lambda cs: all(c["VpcEndpointState"] in _CONN_ENDED for c in cs),
                 timeout_s=600.0)
    still = sorted(c["VpcEndpointState"] for c in left if c["VpcEndpointState"] == "available")
    assert still == [], f"endpoint connections still available after the stack delete: {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
