"""deploy-networkmanager-connect-peer-wide-inside-cidr-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-networkmanager-connect-peer-wide-inside-cidr-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "networkmanager"]

# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
# A core network with live attachments deletes over many minutes.
_DELETE_BUDGET_S = 2400.0
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


# Template and check

_BUILD_S = 3000.0
_EDGE_BLOCK = "10.233.4.0/24"
_GOOD_BLOCK = "169.254.91.0/29"
# The guide asks for a /29 from 169.254.0.0/16; one prefix length wider is refused.
_WIDE_BLOCK = "169.254.91.16/28"
_APPLIANCE_GRE = "10.52.6.40"
_APPLIANCE_ASN = 65233
_REFUSED = (
    "IPv4 CIDR has to be a /29 block and IPv6 CIDR has to be a /125 block for InsideCidrBlocks "
    "(Service: NetworkManager, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _policy(region):
    return {
        "version": "2021.12",
        "core-network-configuration": {
            "vpn-ecmp-support": False,
            "asn-ranges": ["64700-64709"],
            "inside-cidr-blocks": ["10.233.0.0/16"],
            "edge-locations": [{"location": region, "inside-cidr-blocks": [_EDGE_BLOCK]}],
        },
        "segments": [{"name": "sdwan", "require-attachment-acceptance": False}],
        "attachment-policies": [{
            "rule-number": 120,
            "condition-logic": "or",
            "conditions": [{"type": "any"}],
            "action": {"association-method": "constant", "segment": "sdwan"},
        }],
    }


def _estate(region, zone):
    arn = "arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}:"
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Global": {"Type": "AWS::NetworkManager::GlobalNetwork", "Properties": {
                "Description": "sim2real connect peer refusal estate"}},
            "Backbone": {"Type": "AWS::NetworkManager::CoreNetwork", "Properties": {
                "GlobalNetworkId": {"Ref": "Global"}, "PolicyDocument": _policy(region)}},
            "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.52.0.0/16"}},
            "Sub": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.52.6.0/24", "AvailabilityZone": zone}},
            "VpcAtt": {"Type": "AWS::NetworkManager::VpcAttachment", "Properties": {
                "CoreNetworkId": {"Ref": "Backbone"},
                "VpcArn": {"Fn::Sub": arn + "vpc/${Vpc}"},
                "SubnetArns": [{"Fn::Sub": arn + "subnet/${Sub}"}]}},
            "GreAtt": {"Type": "AWS::NetworkManager::ConnectAttachment", "Properties": {
                "CoreNetworkId": {"Ref": "Backbone"}, "EdgeLocation": region,
                "TransportAttachmentId": {"Ref": "VpcAtt"}, "Options": {"Protocol": "GRE"}}},
        },
        "Outputs": {"GreAttId": {"Value": {"Ref": "GreAtt"}}},
    })


def _peer(attachment_id, inside_block):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Appliance": {"Type": "AWS::NetworkManager::ConnectPeer", "Properties": {
            "ConnectAttachmentId": attachment_id,
            "PeerAddress": _APPLIANCE_GRE,
            "InsideCidrBlocks": [inside_block],
            "BgpOptions": {"PeerAsn": _APPLIANCE_ASN},
        }}},
        "Outputs": {"ApplianceId": {"Value": {"Ref": "Appliance"}}},
    })


def _zone(ec2):
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "no available availability zone in the region"
    return zones[0]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Connect peer whose BGP inside block is a /28 fails and rolls back.

    The handler refuses it and the attachment lists only the twin peer whose /29 block deployed.
    """
    cf = ctx.client("cloudformation")
    nm = ctx.client("networkmanager")
    zone = _zone(ctx.client("ec2"))

    estate_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnnm-cidr-estate-"),
                             _estate(ctx.region, zone))
    status = wait_stack(cf, estate_id, timeout_s=_BUILD_S)
    assert status == "CREATE_COMPLETE", (
        f"estate stack ended {status!r}: {decisive_rows(stack_events(cf, estate_id))!r}"
    )
    attachment = stack_outputs(cf, estate_id)["GreAttId"]
    assert re.fullmatch(r"attachment-[0-9a-f]{8,17}", attachment), (
        f"Connect attachment Ref is not an attachment id: {attachment!r}"
    )

    # Positive control: the same peer template with a /29 inside block deploys.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnnm-cidr-good-"),
                           _peer(attachment, _GOOD_BLOCK))
    status = wait_stack(cf, good_id, timeout_s=_BUILD_S)
    assert status == "CREATE_COMPLETE", (
        f"control peer stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    good_peer = stack_outputs(cf, good_id)["ApplianceId"]
    assert re.fullmatch(r"connect-peer-[0-9a-f]{8,17}", good_peer), (
        f"Connect peer Ref is not a connect peer id: {good_peer!r}"
    )
    conf = nm.get_connect_peer(ConnectPeerId=good_peer)["ConnectPeer"]["Configuration"]
    assert conf["InsideCidrBlocks"] == [_GOOD_BLOCK], f"control peer configuration {conf!r}"

    bad_name = ctx.unique_name("sim2real-cfnnm-cidr-wide-")
    bad_id = create_stack(ctx, cf, bad_name, _peer(attachment, _WIDE_BLOCK))
    status = wait_stack(cf, bad_id, timeout_s=_BUILD_S)
    assert status == "ROLLBACK_COMPLETE", f"refused peer stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Appliance")
    got = handler_reason(reason, ctx.account, bad_name, attachment)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"

    # Only the control peer exists on the attachment, polled until the listing settles.
    peers = until(
        lambda: sorted(p["ConnectPeerId"] for p in paginate(
            nm, "list_connect_peers", "ConnectPeers", ConnectAttachmentId=attachment)),
        lambda ids: ids == [good_peer], timeout_s=300.0,
    )
    assert peers == [good_peer], f"attachment lists {peers!r}, expected only the control peer"

    # Peers before the attachment they sit on, inside the check where the deletes are slow.
    delete_stack(cf, bad_id)
    delete_stack(cf, good_id)
    delete_stack(cf, estate_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
