"""create-group-subnet-outside-its-named-zone-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-group-subnet-outside-its-named-zone-id-rejected"
GROUP = "zone-placement"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.nano"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, expected a refusal: {result!r}")


def _groups_named(asg, name: str) -> list[dict]:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _read_until(ctx, asg, name: str, view, want):
    """Poll the group's ``view`` until it equals ``want``; on timeout return the last read."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(20.0, min(120.0, left - 60.0))
    while True:
        got = [view(g) for g in _groups_named(asg, name)]
        if got == [want] or time.monotonic() > deadline:
            return got
        time.sleep(2)


def _remove_group(ctx, asg, name: str) -> None:
    """Force-delete ``name`` when it exists and wait until no read returns it."""
    if not _groups_named(asg, name):
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(300.0, left - 30.0))
    while _groups_named(asg, name):
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name!r} still listed after its delete")
        time.sleep(2)


def _zones(ec2) -> list[dict]:
    """Two available zones of the Region that offer the launch template's instance type."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted((z for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered), key=lambda z: z["ZoneName"])
    assert len(zones) >= 2, f"fewer than two available zones offer {_TYPE}: {zones!r}"
    for z in zones[:2]:
        assert re.fullmatch(r"[a-z0-9]+-az\d+", z["ZoneId"]), (
            f"zone {z['ZoneName']!r} has zone id {z['ZoneId']!r}")
    return zones[:2]


def _subnet(ctx, ec2, zone_name: str) -> str:
    """A tagged VPC and one subnet in ``zone_name``, both deleted at the end."""
    tag = [{"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(CidrBlock="10.74.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc), f"CreateVpc returned id {vpc!r}"
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.74.1.0/24", AvailabilityZone=zone_name,
                            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}])
    subnet_id = sub["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet_id), f"CreateSubnet returned id {subnet_id!r}"
    return subnet_id


def _template(ctx, ec2, ssm) -> str:
    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    name = ctx.unique_name("sim2real-zoth-lt-")
    lt = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": image, "InstanceType": _TYPE},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda i=lt: ec2.delete_launch_template(LaunchTemplateId=i),
                             "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(r"lt-[0-9a-f]+", lt), f"CreateLaunchTemplate returned id {lt!r}"
    return lt


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAutoScalingGroup whose subnet sits outside the zone its AvailabilityZoneIds names is a
    ValidationError that makes no group; naming the subnet's own zone id creates one.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_CreateAutoScalingGroup.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    home, other = _zones(ec2)
    subnet = _subnet(ctx, ec2, home["ZoneName"])
    template = _template(ctx, ec2, ctx.client("ssm"))
    base = {
        "MinSize": 0, "MaxSize": 0, "DesiredCapacity": 0, "VPCZoneIdentifier": subnet,
        "LaunchTemplate": {"LaunchTemplateId": template, "Version": "$Default"},
        "Tags": [{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": False}],
    }

    name = ctx.unique_name("sim2real-zoth-asg-")
    ctx.on_cleanup(lambda n=name: _remove_group(ctx, asg, n))
    got = _refusal(lambda: asg.create_auto_scaling_group(
        AutoScalingGroupName=name, AvailabilityZoneIds=[other["ZoneId"]], **base))
    assert got == ("ValidationError", (
        "The availability zones of the specified subnets and the Auto Scaling group do not match")), (
        f"a subnet outside the named zone id gave {got!r}")
    assert _groups_named(asg, name) == [], "the refused create left a group behind"

    asg.create_auto_scaling_group(AutoScalingGroupName=name, AvailabilityZoneIds=[home["ZoneId"]],
                                  **base)
    want = ([home["ZoneName"]], subnet)
    made = _read_until(ctx, asg, name, lambda g: (g["AvailabilityZones"], g["VPCZoneIdentifier"]),
                       want)
    assert made == [want], f"the create naming the subnet's zone id reads back {made!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
