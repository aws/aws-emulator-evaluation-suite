"""deploy-vpc-holding-stack-security-group-delete-vpc-refused."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-vpc-holding-stack-security-group-delete-vpc-refused"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
_CIDR = "10.91.0.0/16"
_VPC_ID = re.compile(r"^vpc-[0-9a-f]{8}([0-9a-f]{9})?$")
_SG_ID = re.compile(r"^sg-[0-9a-f]{8}([0-9a-f]{9})?$")
_STACK_ARN = re.compile(
    r"^arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{12}:stack/[A-Za-z0-9-]+/[0-9a-f-]{36}$")

_TEMPLATE = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {
        "HostNet": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": _CIDR}},
        "Fence": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": "egress limited to the hosting network",
            "VpcId": {"Ref": "HostNet"},
            "SecurityGroupEgress": [
                {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "CidrIp": _CIDR},
            ],
        }},
    },
    "Outputs": {
        "NetId": {"Value": {"Ref": "HostNet"}},
        "FenceId": {"Value": {"Fn::GetAtt": ["Fence", "GroupId"]}},
    },
})


def _bound(ctx, cap_s):
    """Seconds a wait may take: ``cap_s`` clipped to the run's remaining time, floor 10 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 10.0))


def _wait_for(ctx, read, done, cap_s, label):
    """Call ``read`` every 2 s until ``done`` accepts its value; raise with the last one."""
    stop = time.monotonic() + _bound(ctx, cap_s)
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: last read {seen!r}")
        time.sleep(2)


def _stack_status(cf, stack_id):
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _remove(ctx, cf, stack_id):
    """Delete the stack and raise unless it ends DELETE_COMPLETE."""
    status = _wait_for(ctx, lambda: _stack_status(cf, stack_id), lambda s: s in _TERMINAL,
                       600.0, f"stack {stack_id} before delete")
    if status == "DELETE_COMPLETE":
        return
    cf.delete_stack(StackName=stack_id)
    status = _wait_for(ctx, lambda: _stack_status(cf, stack_id),
                       lambda s: s in ("DELETE_COMPLETE", "DELETE_FAILED"), 600.0,
                       f"stack {stack_id} deleting")
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} delete ended {status!r}")


def _error(fn):
    """The (code, message) ``fn`` is refused with; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _vpcs(ec2, vpc_id):
    """CidrBlocks of ``vpc_id`` as a filtered list reads it: empty once it is gone."""
    return [v["CidrBlock"] for page in ec2.get_paginator("describe_vpcs").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]) for v in page["Vpcs"]]


def _groups_in(ec2, vpc_id):
    return sorted(g["GroupId"] for page in ec2.get_paginator("describe_security_groups").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]) for g in page["SecurityGroups"]
        if g["GroupName"] != "default")


@tags("axis:rejection", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """EC2 refuses DeleteVpc on a stack's VPC while the stack's security group is in it.

    The refusal is DependencyViolation and leaves the VPC and the group in place; the stack delete
    then removes the group and the VPC.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/delete-vpc.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-securitygroup.md
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")

    stack_id = cf.create_stack(StackName=ctx.unique_name("sim2real-xsvc-fencednet-"),
                               TemplateBody=_TEMPLATE)["StackId"]
    assert _STACK_ARN.match(stack_id), f"stack id {stack_id!r} is not a stack ARN"
    ctx.on_cleanup(lambda: _remove(ctx, cf, stack_id))
    status = _wait_for(ctx, lambda: _stack_status(cf, stack_id), lambda s: s in _TERMINAL,
                       600.0, "stack creating")
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"

    out = {o["OutputKey"]: o["OutputValue"]
           for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    vpc_id, sg_id = out["NetId"], out["FenceId"]
    assert _VPC_ID.match(vpc_id), f"VPC output {vpc_id!r} is not a vpc- id"
    assert _SG_ID.match(sg_id), f"group output {sg_id!r} is not an sg- id"
    groups = _wait_for(ctx, lambda: _groups_in(ec2, vpc_id), lambda g: g == [sg_id], 60.0,
                       f"non-default groups in {vpc_id}")
    assert groups == [sg_id], f"non-default groups {groups!r}"

    code, msg = _error(lambda: ec2.delete_vpc(VpcId=vpc_id))
    assert (
        code == "DependencyViolation" and msg.startswith("The vpc '")
        and msg.endswith("' has dependencies and cannot be deleted.")
        and _VPC_ID.match(msg[len("The vpc '"):-len("' has dependencies and cannot be deleted.")])
    ), f"DeleteVpc on a VPC holding a group: got {(code, msg)!r}"
    assert _vpcs(ec2, vpc_id) == [_CIDR], f"VPC after the refused delete: {_vpcs(ec2, vpc_id)!r}"
    assert _groups_in(ec2, vpc_id) == [sg_id], "the group left the VPC after the refused delete"
    resources = sorted((r["LogicalResourceId"], r["PhysicalResourceId"], r["ResourceStatus"])
                       for r in cf.describe_stack_resources(StackName=stack_id)["StackResources"])
    assert resources == [("Fence", sg_id, "CREATE_COMPLETE"),
                         ("HostNet", vpc_id, "CREATE_COMPLETE")], f"stack resources {resources!r}"

    _remove(ctx, cf, stack_id)
    _wait_for(ctx, lambda: _vpcs(ec2, vpc_id), lambda v: v == [], 90.0, f"VPC {vpc_id} removal")
    code, msg = _error(lambda: ec2.delete_vpc(VpcId=vpc_id))
    assert (
        code == "InvalidVpcID.NotFound" and msg.startswith("The vpc ID '")
        and msg.endswith("' does not exist")
        and _VPC_ID.match(msg[len("The vpc ID '"):-len("' does not exist")])
    ), f"DeleteVpc on the deleted VPC: got {(code, msg)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
