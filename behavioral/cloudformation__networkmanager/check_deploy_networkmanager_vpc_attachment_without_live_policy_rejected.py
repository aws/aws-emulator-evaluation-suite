"""deploy-networkmanager-vpc-attachment-without-live-policy-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-networkmanager-vpc-attachment-without-live-policy-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "networkmanager"]

# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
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


_POLL_FIRST_S = 2.0
_POLL_CAP_S = 30.0  # Cloud WAN stacks settle over many minutes; the cap keeps the poll count low


def _next_pause(pause):
    """The pause after ``pause``: half again as long, never above the cap."""
    return min(pause * 1.5, _POLL_CAP_S)


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId, backing off from 2 s, until a status in ``terminal``.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    pause = _POLL_FIRST_S
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(pause)
        pause = _next_pause(pause)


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
    """Poll ``fn()``, backing off from 2 s, until ``done(result)``; return the result.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    pause = _POLL_FIRST_S
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(pause)
        pause = _next_pause(pause)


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


# Template and check body

_SEGMENT = "sandbox"
_RULE = 100
_SETTLING = frozenset({"CREATING", "PENDING_NETWORK_UPDATE", "UPDATING"})


def _cloud_wan_policy(region):
    """One edge in the run Region and one segment every VPC attachment joins without acceptance."""
    return {
        "version": "2021.12",
        "core-network-configuration": {
            "asn-ranges": ["64512-65534"],
            "edge-locations": [{"location": region}],
        },
        "segments": [{"name": _SEGMENT, "require-attachment-acceptance": False}],
        "attachment-policies": [{
            "rule-number": _RULE,
            "condition-logic": "or",
            "conditions": [{"type": "attachment-type", "operator": "equals", "value": "vpc"}],
            "action": {"association-method": "constant", "segment": _SEGMENT},
        }],
    }


def _template(region, zone, label, with_policy=True, with_attachment=True):
    resources = {
        "Wan": {"Type": "AWS::NetworkManager::GlobalNetwork", "Properties": {
            "Description": label,
        }},
        "Core": {"Type": "AWS::NetworkManager::CoreNetwork", "Properties": {
            "GlobalNetworkId": {"Ref": "Wan"},
            "Description": label,
        }},
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.72.0.0/16"}},
        "Lan": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.72.4.0/24", "AvailabilityZone": zone,
        }},
    }
    if with_policy:
        resources["Core"]["Properties"]["PolicyDocument"] = _cloud_wan_policy(region)
    outputs = {
        "CoreId": {"Value": {"Ref": "Core"}},
        "VpcId": {"Value": {"Ref": "Net"}},
        "SubnetId": {"Value": {"Ref": "Lan"}},
    }
    if with_attachment:
        resources["Attach"] = {"Type": "AWS::NetworkManager::VpcAttachment", "Properties": {
            "CoreNetworkId": {"Ref": "Core"},
            "VpcArn": {"Fn::Sub": "arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}:vpc/${Net}"},
            "SubnetArns": [
                {"Fn::Sub": "arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}:subnet/${Lan}"},
            ],
            "Options": {"ApplianceModeSupport": True, "DnsSupport": True, "Ipv6Support": False,
                        "SecurityGroupReferencingSupport": False},
            "Tags": [{"Key": "sim2real-wan-attach", "Value": label}],
        }}
        outputs.update({
            "AttachRef": {"Value": {"Ref": "Attach"}},
            "AttachCoreArn": {"Value": {"Fn::GetAtt": ["Attach", "CoreNetworkArn"]}},
            "AttachType": {"Value": {"Fn::GetAtt": ["Attach", "AttachmentType"]}},
            "AttachEdge": {"Value": {"Fn::GetAtt": ["Attach", "EdgeLocation"]}},
            "AttachSegment": {"Value": {"Fn::GetAtt": ["Attach", "SegmentName"]}},
            "AttachOwner": {"Value": {"Fn::GetAtt": ["Attach", "OwnerAccountId"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _zone(ec2):
    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}],
        )["AvailabilityZones"]
    )
    assert zones, "the Region reports no available availability zone"
    return zones[0]


# The handler's refusal, masked: CreateVpcAttachment on a core network that has no live policy.
_REFUSED = (
    "A live policy was not found (Service: NetworkManager, Status Code: 400, Request ID: <id>) "
    "(SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _attachments_for(nm, vpc_arn):
    return [a for a in paginate(nm, "list_attachments", "Attachments", AttachmentType="VPC")
            if a.get("ResourceArn") == vpc_arn]


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack's VPC attachment on a core network with no policy fails and rolls back.

    The handler surfaces the missing live policy and no attachment lists, while the same stack with
    the policy lists one that comes up in its segment and stops listing once an update drops it.
    """
    cf = ctx.client("cloudformation")
    nm = ctx.client("networkmanager")
    ec2 = ctx.client("ec2")
    zone = _zone(ec2)
    bad_label = ctx.unique_name("sim2real-cfnwan-nopol-")
    good_label = ctx.unique_name("sim2real-cfnwan-pol-")

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnwan-nopolstk-"),
                          _template(ctx.region, zone, bad_label, with_policy=False))
    status = wait_stack(cf, bad_id, timeout_s=1500.0)
    assert status == "ROLLBACK_COMPLETE", (
        f"the policy-less stack ended {status!r}: {decisive_rows(stack_events(cf, bad_id))!r}"
    )
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    events = stack_events(cf, bad_id)
    got = handler_reason(failed_reason(events, "Attach"), ctx.account, bad_label)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"
    vpcs = {e["PhysicalResourceId"] for e in events
            if e["LogicalResourceId"] == "Net" and e["ResourceStatus"] == "CREATE_COMPLETE"}
    assert len(vpcs) == 1, f"the policy-less stack created VPCs {sorted(vpcs)!r}"
    partition = bad_id.split(":")[1]
    bad_vpc_arn = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:vpc/{vpcs.pop()}"
    stray = _attachments_for(nm, bad_vpc_arn)
    assert stray == [], f"the refused VPC has attachments {stray!r}"

    # Control: the same stack whose core network carries the policy attaches the VPC.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnwan-polstk-"),
                           _template(ctx.region, zone, good_label))
    status = wait_stack(cf, good_id, timeout_s=2400.0)
    assert status == "CREATE_COMPLETE", (
        f"the control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    out = stack_outputs(cf, good_id)
    good_vpc_arn = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:vpc/{out['VpcId']}"
    att = until(lambda: nm.get_vpc_attachment(AttachmentId=out["AttachRef"])["VpcAttachment"],
                lambda a: a["Attachment"]["State"] not in _SETTLING, timeout_s=1500.0)
    seen = (att["Attachment"]["State"], att["Attachment"].get("SegmentName"),
            att["Attachment"].get("CoreNetworkId"), att["Attachment"].get("ResourceArn"))
    assert seen == ("AVAILABLE", _SEGMENT, out["CoreId"], good_vpc_arn), (
        f"the control attachment reads {seen!r}"
    )
    # The list read that found nothing for the refused VPC sees the control VPC's attachment.
    listed = until(lambda: _attachments_for(nm, good_vpc_arn), bool, timeout_s=120.0)
    ids = [a.get("AttachmentId") for a in listed]
    assert ids == [out["AttachRef"]], f"the control VPC lists {len(ids)} attachment(s): {ids!r}"

    # Drop the control attachment in its own update so the stack delete has only quick deletes.
    cf.update_stack(StackName=good_id, TemplateBody=_template(ctx.region, zone, good_label,
                                                              with_attachment=False))
    status = wait_stack(cf, good_id, timeout_s=1500.0)
    assert status == "UPDATE_COMPLETE", f"attachment-removing update ended {status!r}"
    left = until(lambda: _attachments_for(nm, good_vpc_arn), lambda r: not r, timeout_s=900.0)
    assert left == [], f"the dropped attachment still lists: {left!r}"
    delete_stack(cf, good_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
