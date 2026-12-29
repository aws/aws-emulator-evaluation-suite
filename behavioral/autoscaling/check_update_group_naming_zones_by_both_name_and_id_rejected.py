"""update-group-naming-zones-by-both-name-and-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-group-naming-zones-by-both-name-and-id-rejected"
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


def _zone(ec2) -> dict:
    """An available zone of the Region that offers the launch template's instance type."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted((z for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered), key=lambda z: z["ZoneName"])
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    return zones[0]


def _subnet(ctx, ec2, zone_name: str) -> str:
    """A tagged VPC and one subnet in ``zone_name``, both deleted at the end."""
    tag = [{"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc), f"CreateVpc returned id {vpc!r}"
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.72.1.0/24", AvailabilityZone=zone_name,
                            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}])
    subnet_id = sub["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet_id), f"CreateSubnet returned id {subnet_id!r}"
    return subnet_id


def _template(ctx, ec2, ssm) -> str:
    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    name = ctx.unique_name("sim2real-zupd-lt-")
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
    """UpdateAutoScalingGroup naming zones by both name and id is a ValidationError that applies no
    part of the update, and the same update naming the zone by id alone applies.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_UpdateAutoScalingGroup.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    zone = _zone(ec2)
    zone_name, zone_id = zone["ZoneName"], zone["ZoneId"]
    assert re.fullmatch(r"[a-z0-9]+-az\d+", zone_id), f"zone {zone_name!r} has zone id {zone_id!r}"
    subnet = _subnet(ctx, ec2, zone_name)
    template = _template(ctx, ec2, ctx.client("ssm"))

    name = ctx.unique_name("sim2real-zupd-asg-")
    ctx.on_cleanup(lambda n=name: _remove_group(ctx, asg, n))
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=0, DesiredCapacity=0,
        VPCZoneIdentifier=subnet,
        LaunchTemplate={"LaunchTemplateId": template, "Version": "$Default"},
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": False}])
    sized = lambda g: (g["MaxSize"], g["AvailabilityZones"])  # noqa: E731
    before = _read_until(ctx, asg, name, sized, (0, [zone_name]))
    assert before == [(0, [zone_name])], f"the new group reads back {before!r}"

    got = _refusal(lambda: asg.update_auto_scaling_group(
        AutoScalingGroupName=name, MaxSize=1, AvailabilityZones=[zone_name],
        AvailabilityZoneIds=[zone_id]))
    assert got == ("ValidationError", "AvailabilityZones and AvailabilityZoneIds can't be used "
                   "together. Specify only one of these parameters."), (
        f"an update naming zones by both name and id gave {got!r}")
    held = [sized(g) for g in _groups_named(asg, name)]
    assert held == [(0, [zone_name])], (
        f"the refused update changed the group: {held!r}")

    asg.update_auto_scaling_group(AutoScalingGroupName=name, MaxSize=1, AvailabilityZoneIds=[zone_id])
    want = (1, [zone_name], subnet)
    after = _read_until(ctx, asg, name,
                        lambda g: (g["MaxSize"], g["AvailabilityZones"], g["VPCZoneIdentifier"]), want)
    assert after == [want], f"the update naming the zone by id alone reads back {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
