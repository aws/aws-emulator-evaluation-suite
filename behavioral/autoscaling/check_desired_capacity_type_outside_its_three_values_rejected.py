"""desired-capacity-type-outside-its-three-values-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "desired-capacity-type-outside-its-three-values-rejected"
GROUP = "capacity-management"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_BAD_UNIT = "memory-gib"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {out!r}")


def _on_missing(undo, *codes):
    """A cleanup that accepts only ``codes`` (not-found) as already gone."""
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return go


def _when_released(fn, what):
    """Delete a network resource, backing off while a dependency still holds it."""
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
    raise AssertionError(f"{what} kept a dependency through 10 delete attempts")


def _described(asg, name):
    rows = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    return rows[0] if rows else None


def _drop_group(ctx, asg, name):
    """Force-delete the group when it exists, then read until it is no longer described."""
    if _described(asg, name) is None:
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    left = ctx.time_left()
    end = time.monotonic() + (300.0 if left is None else max(5.0, min(300.0, left - 60.0)))
    while _described(asg, name) is not None:
        if time.monotonic() > end:
            raise AssertionError(f"group {name} is still described after its forced delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAutoScalingGroup refuses a DesiredCapacityType other than units, vcpu or memory-mib with
    a ValidationError and creates no group, while the same request with memory-mib, vcpu or units
    each creates a group that reads that value back.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_CreateAutoScalingGroup.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    label = ctx.unique_name("sim2real-dctype-")
    marks = [{"Key": "sim2real", "Value": CHECK}]

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, f"no available zone in {ctx.region}"
    vpc = ec2.create_vpc(CidrBlock="10.63.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": marks}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc: _when_released(lambda: ec2.delete_vpc(VpcId=v), "the VPC"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned VpcId {vpc!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.63.8.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}],
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=subnet: _when_released(
        lambda: ec2.delete_subnet(SubnetId=s), "the subnet"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"CreateSubnet returned {subnet!r}"

    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"{_AMI_PARAM} resolved to {image!r}, not an image id"
    template = ec2.create_launch_template(
        LaunchTemplateName=label,
        LaunchTemplateData={"ImageId": image},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": marks}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_on_missing(lambda t=template: ec2.delete_launch_template(LaunchTemplateId=t),
                               "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template), (
        f"CreateLaunchTemplate returned LaunchTemplateId {template!r}")

    def _create(name, unit):
        return asg.create_auto_scaling_group(
            AutoScalingGroupName=name,
            MinSize=0,
            MaxSize=0,
            DesiredCapacityType=unit,
            VPCZoneIdentifier=subnet,
            MixedInstancesPolicy={"LaunchTemplate": {
                "LaunchTemplateSpecification": {"LaunchTemplateId": template,
                                                "Version": "$Latest"},
                "Overrides": [{"InstanceRequirements": {
                    "VCpuCount": {"Min": 2, "Max": 2},
                    "MemoryMiB": {"Min": 512, "Max": 512},
                    "BurstablePerformance": "included",
                }}],
            }},
            Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": False}],
        )

    # Registered before the refused call, so a target that wrongly accepts it leaks nothing.
    ctx.on_cleanup(lambda n=label: _drop_group(ctx, asg, n))
    got = _refusal(lambda: _create(label, _BAD_UNIT))
    assert got == ("ValidationError", f"Invalid DesiredCapacityType value '{_BAD_UNIT}', it should be one of "
                                    "vcpu, memory-mib, units"), (
        f"DesiredCapacityType {_BAD_UNIT!r} was refused with {got!r}")
    assert _described(asg, label) is None, (
        f"the refused create still left group {label} behind")

    # Each of the three legal values creates its own group, which reads the value back.
    for unit in ("memory-mib", "vcpu", "units"):
        name = f"{label}-{unit}"
        ctx.on_cleanup(lambda n=name: _drop_group(ctx, asg, n))
        _create(name, unit)
        group = _described(asg, name)
        seen_by = time.monotonic() + 120.0
        while group is None and time.monotonic() < seen_by:
            time.sleep(2)
            group = _described(asg, name)
        assert group is not None, f"the {unit} create left no group {name} to describe"
        assert group.get("DesiredCapacityType") == unit, (
            f"the {unit} group reads DesiredCapacityType {group.get('DesiredCapacityType')!r}")
        bounds = (group["MinSize"], group["MaxSize"], group["DesiredCapacity"])
        assert bounds == (0, 0, 0), f"the {unit} group reads (min, max, desired) {bounds!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
