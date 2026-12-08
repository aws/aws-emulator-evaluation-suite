"""deploy-mediaconnect-flow-vpc-interface-outside-flow-zone-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-mediaconnect-flow-vpc-interface-outside-flow-zone-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "mediaconnect"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack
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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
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


def expect_error(fn, code, message, undo=None, mask=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    ``mask`` maps each run-specific value to the placeholder ``message`` carries in its place.
    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for value, token in (mask or {}).items():
            text = text.replace(value, token)
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_VIF_NAME = "sim2real-vif"
# EC2's answer for an interface id it no longer knows, the id masked as <eni>.
_ENI_GONE = ("InvalidNetworkInterfaceID.NotFound", "The networkInterface ID '<eni>' does not exist")


def _template(flow_name, vif_subnet=None):
    """A VPC, two subnets in two zones, a group, a MediaConnect role and a flow in SubnetA's zone.

    ``vif_subnet`` ("SubnetA" or "SubnetB") adds the flow VPC interface on that subnet.
    """
    tag = [{"Key": "sim2real-flow", "Value": flow_name}]
    resources = {
        "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {
            "CidrBlock": "10.42.0.0/16", "Tags": tag}},
        "SubnetA": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.42.1.0/24", "Tags": tag,
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
        "SubnetB": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.42.2.0/24", "Tags": tag,
            "AvailabilityZone": {"Fn::Select": [1, {"Fn::GetAZs": ""}]}}},
        "Group": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": "sim2real flow vpc interface", "VpcId": {"Ref": "Vpc"},
            "Tags": tag}},
        "Role": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "mediaconnect.amazonaws.com"},
                "Action": "sts:AssumeRole"}]},
            "Policies": [{"PolicyName": "flow-enis", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*",
                    "Action": ["ec2:DescribeNetworkInterfaces", "ec2:DescribeSecurityGroups",
                               "ec2:DescribeSubnets", "ec2:CreateNetworkInterface",
                               "ec2:CreateNetworkInterfacePermission",
                               "ec2:DeleteNetworkInterface",
                               "ec2:DeleteNetworkInterfacePermission"]}]}}],
            "Tags": tag}},
        "Flow": {"Type": "AWS::MediaConnect::Flow", "Properties": {
            "Name": flow_name,
            "AvailabilityZone": {"Fn::GetAtt": ["SubnetA", "AvailabilityZone"]},
            "Source": {"Name": "sim2real-ingest", "Protocol": "rtp", "IngestPort": 5004,
                       "WhitelistCidr": "203.0.113.0/24"},
            "Tags": tag}},
    }
    outputs = {
        "FlowArn": {"Value": {"Ref": "Flow"}},
        "FlowAz": {"Value": {"Fn::GetAtt": ["Flow", "FlowAvailabilityZone"]}},
        "SubnetA": {"Value": {"Ref": "SubnetA"}},
        "SubnetB": {"Value": {"Ref": "SubnetB"}},
        "Group": {"Value": {"Ref": "Group"}},
        "RoleArn": {"Value": {"Fn::GetAtt": ["Role", "Arn"]}},
    }
    if vif_subnet is not None:
        resources["VpcIf"] = {"Type": "AWS::MediaConnect::FlowVpcInterface", "Properties": {
            "FlowArn": {"Ref": "Flow"}, "Name": _VIF_NAME,
            "RoleArn": {"Fn::GetAtt": ["Role", "Arn"]},
            "SecurityGroupIds": [{"Ref": "Group"}], "SubnetId": {"Ref": vif_subnet}}}
        outputs["VpcIfRef"] = {"Value": {"Ref": "VpcIf"}}
        outputs["VpcIfEnis"] = {"Value": {"Fn::Join": [
            ",", {"Fn::GetAtt": ["VpcIf", "NetworkInterfaceIds"]}]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})

# The masked handler refusal of an interface whose subnet sits outside the flow's zone.
_REJECTED = (
    "Validation failed:\nThe subnet specified for the VPC interface must be located in the same "
    "Availability Zone as the flow. Update the request and try again. (Service: MediaConnect, "
    "Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _update(cf, stack_id, template):
    cf.update_stack(StackName=stack_id, TemplateBody=template, Capabilities=["CAPABILITY_IAM"])
    return wait_stack(cf, stack_id, timeout_s=420.0)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A flow VPC interface on a subnet outside the flow's zone fails and rolls back, adding none.

    The same interface on a subnet in the flow's zone then deploys onto the same flow.
    """
    cf = ctx.client("cloudformation")
    mc = ctx.client("mediaconnect")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-cfnmc-vifaz-")
    flow_name = ctx.unique_name("sim2real-cfnmc-vz-")

    stack_id = create_stack(ctx, cf, stack, _template(flow_name),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=420.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    base = stack_outputs(cf, stack_id)
    flow_arn = base["FlowArn"]
    partition = stack_id.split(":")[1]
    flow_shape = re.compile(
        rf"arn:{partition}:mediaconnect:{ctx.region}:{ctx.account}:flow:[A-Za-z0-9-]+:"
        + re.escape(flow_name)
    )
    assert flow_shape.fullmatch(flow_arn), f"Ref is not this flow's ARN: {flow_arn!r}"
    zones = {s["SubnetId"]: s["AvailabilityZone"] for s in ec2.describe_subnets(
        SubnetIds=[base["SubnetA"], base["SubnetB"]])["Subnets"]}
    assert zones[base["SubnetA"]] == base["FlowAz"] != zones[base["SubnetB"]], (
        f"flow zone {base['FlowAz']!r}, subnet zones {zones!r}"
    )

    status = _update(cf, stack_id, _template(flow_name, "SubnetB"))
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"cross-zone interface update ended {status!r}"
    rows = validation_rows(cf, stack_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, stack_id), "VpcIf")
    got = handler_reason(reason, ctx.account, flow_name, base["SubnetB"], base["SubnetA"],
                         base["FlowAz"], zones[base["SubnetB"]])
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"
    refused = mc.describe_flow(FlowArn=flow_arn)["Flow"]
    assert refused.get("VpcInterfaces", []) == [], (
        f"the refused interface is on the flow: {refused['VpcInterfaces']!r}"
    )

    # Control: only the subnet changes, to the one in the flow's zone.
    status = _update(cf, stack_id, _template(flow_name, "SubnetA"))
    assert status == "UPDATE_COMPLETE", (
        f"same-zone interface update ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id))!r}"
    )
    eni_ids = stack_outputs(cf, stack_id)["VpcIfEnis"].split(",")
    assert eni_ids and all(re.fullmatch(r"eni-[0-9a-f]+", e) for e in eni_ids), (
        f"GetAtt ENIs {eni_ids!r}"
    )
    names = [(v["Name"], v["SubnetId"]) for v in
             mc.describe_flow(FlowArn=flow_arn)["Flow"].get("VpcInterfaces", [])]
    assert names == [(_VIF_NAME, base["SubnetA"])], f"flow VPC interfaces {names!r}"

    # Drop the interface and wait out its network interfaces before the network goes.
    status = _update(cf, stack_id, _template(flow_name))
    assert status == "UPDATE_COMPLETE", f"interface-removing update ended {status!r}"
    for eni in eni_ids:
        until_raises(lambda e=eni: ec2.describe_network_interfaces(NetworkInterfaceIds=[e]),
                     timeout_s=240.0)
        expect_error(lambda e=eni: ec2.describe_network_interfaces(NetworkInterfaceIds=[e]),
                     *_ENI_GONE, mask={eni: "<eni>"})


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
