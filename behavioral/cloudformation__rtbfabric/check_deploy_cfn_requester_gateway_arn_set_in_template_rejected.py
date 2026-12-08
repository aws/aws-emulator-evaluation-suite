"""deploy-cfn-requester-gateway-arn-set-in-template-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-requester-gateway-arn-set-in-template-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "rtbfabric"]

_TERMINAL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AWS::RTBFabric::RequesterGateway's Arn comes from the service via Fn::GetAtt and Ref.
    A template setting Arn to that gateway's is refused in validation as a conflict, building nothing.
    """
    cfn = ctx.client("cloudformation")
    rtb = ctx.client("rtbfabric")
    hold = {"stacks": set(), "deadline": None}
    vpc_id, subnet_id, sg_id = _network(ctx, hold)

    good = ctx.unique_name("sim2real-rtbcfn-ok")
    ctx.on_cleanup(_stack_teardown(cfn, rtb, good, vpc_id, hold))
    cfn.create_stack(StackName=good, TemplateBody=_template(vpc_id, subnet_id, sg_id, None),
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    built = _settle(ctx, cfn, good)
    assert built["StackStatus"] == "CREATE_COMPLETE", f"stack ended {built['StackStatus']!r}"
    out = {o["OutputKey"]: o["OutputValue"] for o in built.get("Outputs", [])}
    gw = out.get("GatewayId", "")
    assert re.fullmatch(r"rtb-gw-[a-z0-9-]{1,25}", gw), f"GetAtt GatewayId {gw!r} lacks the shape"
    arn = out.get("GatewayArn", "")
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:rtbfabric:{re.escape(ctx.region)}:{ctx.account}:gateway/{re.escape(gw)}", arn
    ), f"GetAtt Arn has the wrong form for its gateway: {arn!r}"
    assert out.get("GatewayRef") == arn, "Ref of the gateway is not its GetAtt Arn"
    physical = cfn.describe_stack_resource(StackName=good, LogicalResourceId="Gateway")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == arn, (
        "the stack's physical id for the gateway is not its GetAtt Arn"
    )

    live = rtb.get_requester_gateway(gatewayId=gw)
    assert live["status"] == "ACTIVE", f"deployed gateway is {live['status']!r}"
    assert live["vpcId"] == vpc_id, "deployed gateway is not in the template's VPC"
    listed = rtb.list_tags_for_resource(resourceArn=arn).get("tags") or {}
    assert listed.get("purpose") == "arn-read-only", (
        f"the GetAtt Arn does not address the gateway that carries the template tag: {listed!r}"
    )

    bad = ctx.unique_name("sim2real-rtbcfn-arn")
    ctx.on_cleanup(_stack_teardown(cfn, rtb, bad, vpc_id, hold))
    cfn.create_stack(StackName=bad, TemplateBody=_template(vpc_id, subnet_id, sg_id, arn),
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    refused = _settle(ctx, cfn, bad)
    assert refused["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"a template setting Arn ended {refused['StackStatus']!r}, wanted ROLLBACK_COMPLETE"
    )
    statuses = [e["ResourceStatus"] for e in _resource_events(cfn, bad, "Gateway")]
    assert statuses == [], f"the refused gateway resource was provisioned: {statuses!r}"
    ops = _operation_events(cfn, bad)
    stack_failed = [
        e for e in ops
        if e.get("ResourceType") == "AWS::CloudFormation::Stack" and e.get("ResourceStatus") == "CREATE_FAILED"
    ]
    assert [e.get("DetailedStatus") for e in stack_failed] == ["VALIDATION_FAILED"], (
        f"the stack's CREATE_FAILED is not one validation failure: {stack_failed!r}"
    )
    found = [e for e in ops if e.get("EventType") == "VALIDATION_ERROR"]
    assert len(found) == 1, f"validation errors were {found!r}, wanted one for the gateway"
    err = found[0]
    assert (err.get("LogicalResourceId"), err.get("ResourceType"), err.get("ValidationPath")) == (
        "Gateway", "AWS::RTBFabric::RequesterGateway", "/Resources/Gateway"
    ), f"the validation error does not address the gateway resource: {err!r}"
    assert (err.get("ValidationName"), err.get("ValidationStatus")) == (
        "NAME_CONFLICT_VALIDATION", "FAILED"
    ), f"the gateway was not refused as an identifier conflict: {err!r}"
    assert not err.get("PhysicalResourceId"), "the refused gateway resource carries a physical id"
    reason = err.get("ValidationStatusReason") or ""
    assert f"'{arn}'" in reason and "already exists" in reason, (
        f"the refusal does not name the template's Arn as an existing identifier: {reason!r}"
    )

    in_vpc = _gateways_in(rtb, vpc_id)
    assert in_vpc == [gw], f"gateways in the template's VPC are {len(in_vpc)}, wanted only the first"
    again = rtb.list_tags_for_resource(resourceArn=arn).get("tags") or {}
    assert again == listed, f"the deployed gateway's tags changed: {again!r}"


def _template(vpc_id, subnet_id, sg_id, arn):
    """A one-gateway template; ``arn`` sets the read-only Arn property when given."""
    props = {
        "VpcId": vpc_id,
        "SubnetIds": [subnet_id],
        "SecurityGroupIds": [sg_id],
        "Description": "arn read only",
        "Tags": [{"Key": "purpose", "Value": "arn-read-only"}, {"Key": "sim2real", "Value": CHECK}],
    }
    if arn:
        props["Arn"] = arn
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Gateway": {"Type": "AWS::RTBFabric::RequesterGateway", "Properties": props}},
        "Outputs": {
            "GatewayArn": {"Value": {"Fn::GetAtt": ["Gateway", "Arn"]}},
            "GatewayRef": {"Value": {"Ref": "Gateway"}},
            "GatewayId": {"Value": {"Fn::GetAtt": ["Gateway", "GatewayId"]}},
        },
    })


def _resource_events(cfn, stack, logical):
    found = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack):
        found.extend(e for e in page["StackEvents"] if e["LogicalResourceId"] == logical)
    return found


def _operation_events(cfn, stack):
    found = []
    for page in cfn.get_paginator("describe_events").paginate(StackName=stack):
        found.extend(page["OperationEvents"])
    return found


def _gateways_in(rtb, vpc_id):
    """Requester gateway ids, not deleted, whose VPC is ``vpc_id``."""
    ids, token = [], None
    while True:
        page = rtb.list_requester_gateways(**({"nextToken": token} if token else {}))
        for gid in page.get("gatewayIds", []):
            try:
                cur = rtb.get_requester_gateway(gatewayId=gid)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    continue
                raise
            if cur.get("vpcId") == vpc_id and cur["status"] != "DELETED":
                ids.append(gid)
        token = page.get("nextToken")
        if not token:
            return sorted(ids)


def _settle(ctx, cfn, stack):
    """Poll a stack until it reaches a terminal status."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(left - 300, 1500) if left else 1500)
    while True:
        cur = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if cur["StackStatus"] in _TERMINAL:
            return cur
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {cur['StackStatus']!r} at the deadline")
        time.sleep(2)


# A stack's gateway sits in the check's network and holds it: deleting the VPC, subnet or
# security group while the gateway is still creating breaks the gateway's provisioning. A stack's
# teardown waits for the stack to leave every *_IN_PROGRESS status, deletes it and waits for
# DELETE_COMPLETE; the last stack's teardown then waits until no requester gateway is left in the
# VPC, and only then is the network released. A teardown that cannot get there raises, and every
# network delete then refuses, so the network stays in place. The window is shared by both
# stacks and, with the network deletes, fits the suite's cleanup budget.
_STACK_TEARDOWN_S = 1500.0


def _stack_teardown(cfn, rtb, stack, vpc_id, hold):
    """The teardown of ``stack``, holding the network in ``hold`` until it is done."""
    hold["stacks"].add(stack)

    def status():
        try:
            return cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if "does not exist" in exc.response["Error"].get("Message", ""):
                return "DELETE_COMPLETE"
            raise

    def until(done, what):
        delay = 2.0
        while not done():
            if time.monotonic() >= hold["deadline"]:
                raise AssertionError(
                    f"stack {stack!r}: {what} not reached within {_STACK_TEARDOWN_S:.0f} s; "
                    "the VPC, subnet and security group are kept"
                )
            time.sleep(delay)
            delay = min(delay * 2, 15.0)

    def undo():
        if hold["deadline"] is None:
            hold["deadline"] = time.monotonic() + _STACK_TEARDOWN_S
        until(lambda: not status().endswith("_IN_PROGRESS"), "a settled status")
        if status() != "DELETE_COMPLETE":
            cfn.delete_stack(StackName=stack)
            until(lambda: status() in ("DELETE_COMPLETE", "DELETE_FAILED"), "the end of its delete")
            assert status() == "DELETE_COMPLETE", f"stack delete ended DELETE_FAILED: {stack!r}"
        if hold["stacks"] == {stack}:
            until(lambda: not _gateways_in(rtb, vpc_id), "no requester gateway left in the VPC")
        hold["stacks"].discard(stack)

    return undo


def _network(ctx, hold):
    """A VPC with one subnet and one security group, each removed after the stacks."""
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-rtbcfn")
    tag = [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(
        CidrBlock="10.44.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(
        lambda v=vpc: _ec2_delete(ec2, hold, "delete_vpc", "InvalidVpcID.NotFound", VpcId=v)
    )
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert zones, "no available Availability Zone in the Region"
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.44.2.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        lambda s=subnet: _ec2_delete(
            ec2, hold, "delete_subnet", "InvalidSubnetID.NotFound", SubnetId=s
        )
    )
    sg = ec2.create_security_group(
        VpcId=vpc,
        GroupName=label,
        Description="requester gateway template",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    ctx.on_cleanup(
        lambda g=sg: _ec2_delete(
            ec2, hold, "delete_security_group", "InvalidGroup.NotFound", GroupId=g
        )
    )
    return vpc, subnet, sg


def _ec2_delete(ec2, hold, op, not_found, **ident):
    """Delete one network resource, waiting out interfaces the gateway leaves behind; refused
    while a stack in ``hold`` is not yet deleted."""
    if hold["stacks"]:
        raise AssertionError(
            f"{op}({ident}) not run: stack(s) {sorted(hold['stacks'])} not deleted"
        )
    delay = 2.0
    for _ in range(10):
        try:
            getattr(ec2, op)(**ident)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code != "DependencyViolation":
                raise
        time.sleep(delay)
        delay = min(delay * 2, 60.0)
    getattr(ec2, op)(**ident)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
