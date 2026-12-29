"""create-with-desired-capacity-below-min-size-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-with-desired-capacity-below-min-size-rejected"
GROUP = "capacity-management"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"accepted where a refusal was expected: {out!r}")


def _gone_ok(undo, *codes):
    """A cleanup where only the not-found ``codes`` mean the resource is already deleted."""
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return go


def _retry_in_use(fn, what):
    """Delete a network resource, backing off while something still depends on it."""
    nap = 2.0
    for _ in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation":
                raise
        time.sleep(nap)
        nap = min(nap * 2, 30.0)
    raise AssertionError(f"{what} still had a dependency after 10 delete attempts")


def _read(asg, name):
    rows = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    return rows[0] if rows else None


def _retire(ctx, asg, name):
    """Force-delete the group if it is described, then read until it no longer is."""
    if _read(asg, name) is None:
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    left = ctx.time_left()
    end = time.monotonic() + (300.0 if left is None else max(5.0, min(300.0, left - 60.0)))
    while _read(asg, name) is not None:
        if time.monotonic() > end:
            raise AssertionError(f"group {name} is still described after its forced delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAutoScalingGroup refuses a DesiredCapacity below MinSize with a ValidationError naming
    both bounds and creates no group; lowering MinSize to the desired value makes it accepted.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_CreateAutoScalingGroup.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    label = ctx.unique_name("sim2real-dbelow-")
    marks = [{"Key": "sim2real", "Value": CHECK}]

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, f"no available zone in {ctx.region}"
    vpc = ec2.create_vpc(CidrBlock="10.65.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": marks}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc: _retry_in_use(lambda: ec2.delete_vpc(VpcId=v), "the VPC"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned VpcId {vpc!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.65.3.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}],
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=subnet: _retry_in_use(
        lambda: ec2.delete_subnet(SubnetId=s), "the subnet"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"CreateSubnet returned {subnet!r}"

    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"{_AMI_PARAM} resolved to {image!r}, not an image id"
    template = ec2.create_launch_template(
        LaunchTemplateName=label,
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.nano"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": marks}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_gone_ok(lambda t=template: ec2.delete_launch_template(LaunchTemplateId=t),
                            "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template), (
        f"CreateLaunchTemplate returned LaunchTemplateId {template!r}")

    def _create(min_size):
        return asg.create_auto_scaling_group(
            AutoScalingGroupName=label,
            LaunchTemplate={"LaunchTemplateId": template, "Version": "$Latest"},
            MinSize=min_size,
            MaxSize=1,
            DesiredCapacity=0,
            VPCZoneIdentifier=subnet,
            Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": False}],
        )

    # Registered before the refused call, so a target that wrongly accepts it leaks nothing.
    ctx.on_cleanup(lambda n=label: _retire(ctx, asg, n))
    got = _refused(lambda: _create(1))
    assert got == ("ValidationError",
                   "Desired capacity:0 must be between the specified min size:1 and max size:1"), (
        f"DesiredCapacity 0 under MinSize 1 was refused with {got!r}")
    assert _read(asg, label) is None, f"the refused create still left group {label} behind"

    _create(0)
    group = _read(asg, label)
    seen_by = time.monotonic() + 120.0
    while group is None and time.monotonic() < seen_by:
        time.sleep(2)
        group = _read(asg, label)
    assert group is not None, f"the accepted create left no group {label} to describe"
    bounds = (group["MinSize"], group["MaxSize"], group["DesiredCapacity"])
    assert bounds == (0, 1, 0), f"the accepted group reads (min, max, desired) {bounds!r}"
    assert group["Instances"] == [], f"a desired capacity of 0 holds {group['Instances']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
