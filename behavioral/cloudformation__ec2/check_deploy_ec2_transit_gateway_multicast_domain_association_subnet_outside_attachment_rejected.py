"""deploy-ec2-transit-gateway-multicast-domain-association-subnet-outside-attachment-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ec2-transit-gateway-multicast-domain-association-subnet-outside-attachment-rejected"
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


# ---- Check-specific: the template, then run(). ----

_VPC_CIDR = "10.63.0.0/16"
_ATTACHED_CIDR = "10.63.1.0/24"
_OTHER_CIDR = "10.63.2.0/24"


def _association(subnet_logical_id):
    return {"Type": "AWS::EC2::TransitGatewayMulticastDomainAssociation", "Properties": {
        "TransitGatewayMulticastDomainId": {"Ref": "Domain"},
        "TransitGatewayAttachmentId": {"Ref": "Attachment"},
        "SubnetId": {"Ref": subnet_logical_id},
    }}


def _template(name, with_outside=False):
    tag = [{"Key": "sim2real-mcastneg", "Value": name}]
    resources = {
        "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": _VPC_CIDR, "Tags": tag}},
        "AttachedSubnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": _ATTACHED_CIDR,
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}, "Tags": tag,
        }},
        "OtherSubnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": _OTHER_CIDR,
            "AvailabilityZone": {"Fn::Select": [1, {"Fn::GetAZs": ""}]}, "Tags": tag,
        }},
        "Gateway": {"Type": "AWS::EC2::TransitGateway", "Properties": {
            "Description": f"{name} gateway", "MulticastSupport": "enable", "Tags": tag,
        }},
        "Domain": {"Type": "AWS::EC2::TransitGatewayMulticastDomain", "Properties": {
            "TransitGatewayId": {"Ref": "Gateway"}, "Tags": tag,
        }},
        "Attachment": {"Type": "AWS::EC2::TransitGatewayVpcAttachment", "Properties": {
            "TransitGatewayId": {"Ref": "Gateway"}, "VpcId": {"Ref": "Vpc"},
            "SubnetIds": [{"Ref": "AttachedSubnet"}], "Tags": tag,
        }},
        "AttachedAssociation": _association("AttachedSubnet"),
    }
    if with_outside:
        resources["OutsideAssociation"] = _association("OtherSubnet")
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
        "Outputs": {k: {"Value": {"Ref": k}} for k in
                    ("Vpc", "AttachedSubnet", "OtherSubnet", "Domain", "Attachment")},
    })


def _associations(ec2, domain_id):
    return sorted(
        (a.get("TransitGatewayAttachmentId"), a.get("Subnet", {}).get("SubnetId"),
         a.get("Subnet", {}).get("State"))
        for a in paginate(ec2, "get_transit_gateway_multicast_domain_associations",
                          "MulticastDomainAssociations", TransitGatewayMulticastDomainId=domain_id)
    )


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A multicast domain association naming a subnet outside the attachment fails and rolls back.

    The twin association on the attached subnet deploys and stays; the refused one never appears.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-xsvc-mcastneg-")

    stack_id = create_stack(ctx, cf, name, _template(name))
    status = wait_stack(cf, stack_id, timeout_s=1200.0)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    domain_id, attach_id = out["Domain"], out["Attachment"]
    control = [(attach_id, out["AttachedSubnet"], "associated")]
    rows = until(lambda: _associations(ec2, domain_id),
                 lambda r: bool(r) and all(x[2] == "associated" for x in r), timeout_s=300.0)
    assert rows == control, f"control associations {rows!r}, expected {control!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(name, with_outside=True))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"update adding the outside subnet ended {status!r}"
    rows = validation_rows(cf, stack_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    events = stack_events(cf, stack_id)
    decisive = decisive_rows(events, "OutsideAssociation")
    assert decisive == [("OutsideAssociation", "CREATE_FAILED"),
                        ("OutsideAssociation", "DELETE_COMPLETE")], f"rows {decisive!r}"
    other = out["OtherSubnet"]
    zone = ec2.describe_subnets(SubnetIds=[other])["Subnets"][0]["AvailabilityZone"]
    want = (
        "Transit Gateway Attachment <name> is not available in availability zone <name> "
        "(subnet <name>). (Service: Ec2, Status Code: 400, Request ID: <id>) "
        "(SDK Attempt Count: <n>)",
        "GeneralServiceException",
    )
    got = handler_reason(failed_reason(events, "OutsideAssociation"), ctx.account,
                         attach_id, zone, other)
    assert got == want, f"handler reason {got!r}, expected {want!r}"

    # The refused subnet never joined the domain; the twin on the attached subnet is untouched.
    rows = until(lambda: _associations(ec2, domain_id), lambda r: r == control, timeout_s=120.0)
    assert rows == control, f"after the rollback the domain lists {rows!r}, expected {control!r}"
    outside = paginate(ec2, "get_transit_gateway_multicast_domain_associations",
                       "MulticastDomainAssociations", TransitGatewayMulticastDomainId=domain_id,
                       Filters=[{"Name": "subnet-id", "Values": [other]}])
    assert outside == [], f"the refused subnet is listed: {outside!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
