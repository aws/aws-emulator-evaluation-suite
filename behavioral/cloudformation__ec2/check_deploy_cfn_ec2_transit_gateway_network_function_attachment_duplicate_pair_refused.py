"""deploy-cfn-ec2-transit-gateway-network-function-attachment-duplicate-pair-refused."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-ec2-transit-gateway-network-function-attachment-duplicate-pair-refused"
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



# ---- A second attachment for a transit gateway and endpoint service pair already joined. ----

_CREATE_WAIT_S = 1500.0
_SETTLING = frozenset({"pending", "pendingAcceptance", "modifying"})
_ENDED = frozenset({"deleted", "failed", "rejected"})


def _zone(ec2):
    """The Region's first available Availability Zone name."""
    names = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}],
    )["AvailabilityZones"])
    assert names, "the Region reports no available Availability Zone"
    return names[0]


def _joined(label, zone):
    """An endpoint service fronting a gateway load balancer, a hub, and one attachment joining them."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.141.0.0/16"}},
            "LbSubnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Net"}, "CidrBlock": "10.141.32.0/24",
                "AvailabilityZone": zone}},
            "Gwlb": {"Type": "AWS::ElasticLoadBalancingV2::LoadBalancer", "Properties": {
                "Type": "gateway", "Subnets": [{"Ref": "LbSubnet"}]}},
            "EndpointService": {"Type": "AWS::EC2::VPCEndpointService", "Properties": {
                "GatewayLoadBalancerArns": [{"Ref": "Gwlb"}], "AcceptanceRequired": False}},
            "Tgw": {"Type": "AWS::EC2::TransitGateway", "Properties": {
                "Description": f"{label} transit gateway"}},
            "FirstAttachment": {
                "Type": "AWS::EC2::TransitGatewayNetworkFunctionAttachment",
                "Properties": {
                    "TransitGatewayId": {"Ref": "Tgw"},
                    "ServiceName": {"Fn::Sub":
                                    "com.amazonaws.vpce.${AWS::Region}.${EndpointService}"},
                    "AvailabilityZones": [zone],
                }},
        },
        "Outputs": {
            "Tgw": {"Value": {"Ref": "Tgw"}},
            "EndpointService": {"Value": {"Ref": "EndpointService"}},
            "FirstAttachment": {"Value": {"Ref": "FirstAttachment"}},
        },
    })


def _on_hub(ec2, tgw):
    """``(attachment id, state)`` of every network function attachment on ``tgw``, every page."""
    rows, token = [], None
    while True:
        kw = {"Filters": [{"Name": "transit-gateway-id", "Values": [tgw]}]}
        if token:
            kw["NextToken"] = token
        page = ec2.describe_transit_gateway_network_function_attachments(**kw)
        rows.extend((r["TransitGatewayAttachmentId"], r["State"])
                    for r in page.get("TransitGatewayNetworkFunctionAttachments", []))
        token = page.get("NextToken")
        if not token:
            return sorted(rows)


def _drop_stray(ec2, attachment):
    """Delete an attachment the refused call should never have made; wait until it has ended."""
    try:
        ec2.delete_transit_gateway_network_function_attachment(
            TransitGatewayAttachmentId=attachment)
    except ec2.exceptions.ClientError as exc:
        if exc.response["Error"].get("Code") == "InvalidTransitGatewayAttachmentID.NotFound":
            return
        raise
    until(lambda: [r["State"] for r in ec2.describe_transit_gateway_attachments(
        TransitGatewayAttachmentIds=[attachment])["TransitGatewayAttachments"]],
          lambda sts: all(st in _ENDED for st in sts), timeout_s=600.0)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """EC2 refuses a second network function attachment for a transit gateway and service a stack joined.

    The refusal names the service and the transit gateway; the hub keeps exactly the stack's
    attachment, still available, which the same pair and zone created.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    zone = _zone(ec2)
    first = ctx.unique_name("sim2real-cfnnfa-dup-a-")
    second = ctx.unique_name("sim2real-cfnnfa-dup-b-")

    # The control: the same pair and zone, declared on a fresh hub, deploys.
    first_id = create_stack(ctx, cf, first, _joined(first, zone))
    status = wait_stack(cf, first_id, timeout_s=_CREATE_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, first_id))!r}"
    )
    out = stack_outputs(cf, first_id)
    tgw, attachment, service_id = out["Tgw"], out["FirstAttachment"], out["EndpointService"]
    assert re.fullmatch(r"tgw-[0-9a-f]{17}", tgw), f"Ref Tgw is not a transit gateway id: {tgw!r}"
    assert re.fullmatch(r"tgw-attach-[0-9a-f]{17}", attachment), (
        f"Ref FirstAttachment is not a transit gateway attachment id: {attachment!r}"
    )
    assert re.fullmatch(r"vpce-svc-[0-9a-f]{17}", service_id), (
        f"Ref EndpointService is not an endpoint service id: {service_id!r}"
    )
    service_name = f"com.amazonaws.vpce.{ctx.region}.{service_id}"
    # The stack completes while the auto-accepted connection may still be pending; poll it settled.
    before = until(lambda: _on_hub(ec2, tgw),
                   lambda rows: bool(rows) and all(st not in _SETTLING for _, st in rows),
                   timeout_s=900.0)
    assert before == [(attachment, "available")], f"the hub lists {before!r} before the refusal"

    try:
        made = ec2.create_transit_gateway_network_function_attachment(
            TransitGatewayId=tgw, ServiceName=service_name, AvailabilityZones=[zone],
            TagSpecifications=[{"ResourceType": "transit-gateway-attachment",
                                "Tags": [{"Key": "sim2real", "Value": second}]}],
        )
    except ec2.exceptions.ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), err.get("Message"))
    else:
        stray = made["TransitGatewayNetworkFunctionAttachment"]["TransitGatewayAttachmentId"]
        ctx.on_cleanup(lambda att=stray: _drop_stray(ec2, att))
        raise AssertionError("a second attachment for the already joined pair was accepted")
    want = ("DuplicateTransitGatewayAttachment",
            f"Attachment to {service_name} already exists on {tgw}")
    shown = (got[0], (got[1] or "").replace(service_name, "<service>").replace(tgw, "<tgw>"))
    assert got == want, (
        f"refusal {shown!r}, expected (code, 'Attachment to <service> already exists on <tgw>')"
    )

    after = _on_hub(ec2, tgw)
    assert after == [(attachment, "available")], (
        f"after the refused duplicate the hub lists {after!r}, expected only the first attachment"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
