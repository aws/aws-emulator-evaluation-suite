"""omitted-desired-capacity-starts-the-group-at-its-min-size."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "omitted-desired-capacity-starts-the-group-at-its-min-size"
GROUP = "capacity-management"
SERVICES = ["autoscaling"]

_TYPE = "t3.nano"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _wait_for(ctx, read, ok, what, *, cap_s=900.0, every_s=2.0):
    """Read until ``ok`` holds and return that read; raise naming ``what`` at the deadline."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    stop = time.monotonic() + budget
    seen = read()
    while not ok(seen):
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: not reached in {budget:.0f}s, last read {seen!r}")
        time.sleep(every_s)
        seen = read()
    return seen


def _quiet_codes(undo, *codes):
    """Run ``undo``; only the named not-found codes count as already done."""
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return go


def _delete_retrying(fn, what):
    """Delete a network piece that stays in use until terminated instances release their ENIs."""
    pause = 2.0
    for _ in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"{what} still had dependents after 10 delete attempts")


def _own_subnet(ctx, ec2, label):
    """A VPC and one subnet of the check's own, in an available zone that sells the instance type."""
    sold = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in sold)
    assert zones, f"no available zone in {ctx.region} sells {_TYPE}; offered in {sorted(sold)!r}"
    marks = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]
    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": marks}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc: _delete_retrying(lambda: ec2.delete_vpc(VpcId=v), "the VPC"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned VpcId {vpc!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}],
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=subnet: _delete_retrying(
        lambda: ec2.delete_subnet(SubnetId=s), "the subnet"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"CreateSubnet returned {subnet!r}"
    return subnet


def _group(asg, name):
    found = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    return found[0] if found else None


def _remove_group(ctx, asg, name):
    """Force-delete the group, then read until no describe returns it."""
    if _group(asg, name) is None:
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_for(ctx, lambda: _group(asg, name), lambda g: g is None,
              f"group {name} gone after a forced delete", cap_s=600.0, every_s=2.0)


def _members(asg, name):
    group = _group(asg, name)
    return sorted(i["InstanceId"] for i in group["Instances"]) if group else []


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A group created with MinSize 1 and no DesiredCapacity records DesiredCapacity 1 and launches
    exactly one instance, which EC2 reports running inside the check's own subnet.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_CreateAutoScalingGroup.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    label = ctx.unique_name("sim2real-dfmin-")
    subnet = _own_subnet(ctx, ec2, label)

    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"{_AMI_PARAM} resolved to {image!r}, not an image id"
    marks = [{"Key": "sim2real", "Value": CHECK}]
    template = ec2.create_launch_template(
        LaunchTemplateName=label,
        LaunchTemplateData={
            "ImageId": image,
            "InstanceType": _TYPE,
            "TagSpecifications": [{"ResourceType": "instance", "Tags": marks},
                                  {"ResourceType": "volume", "Tags": marks}],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": marks}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_quiet_codes(
        lambda t=template: ec2.delete_launch_template(LaunchTemplateId=t),
        "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template), (
        f"CreateLaunchTemplate returned LaunchTemplateId {template!r}")

    asg.create_auto_scaling_group(
        AutoScalingGroupName=label,
        LaunchTemplate={"LaunchTemplateId": template, "Version": "$Latest"},
        MinSize=1,
        MaxSize=2,
        VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": False}],
    )
    ctx.on_cleanup(lambda n=label: _remove_group(ctx, asg, n))

    group = _wait_for(ctx, lambda: _group(asg, label), lambda g: g is not None,
                      f"group {label} described after its create", cap_s=120.0)
    assert (group["MinSize"], group["MaxSize"]) == (1, 2), (
        f"bounds read back as {(group['MinSize'], group['MaxSize'])!r}, expected (1, 2)")
    assert group["DesiredCapacity"] == group["MinSize"] == 1, (
        f"with no DesiredCapacity sent, DesiredCapacity read back {group['DesiredCapacity']!r}, "
        f"expected the MinSize 1")

    launched = _wait_for(ctx, lambda: _members(asg, label), lambda ids: len(ids) >= 1,
                         "an instance launched for the default desired capacity")
    # Three further reads one apart: the group holds one instance, never a second.
    for read in range(3):
        time.sleep(2)
        now = _members(asg, label)
        assert now == launched, (
            f"read {read + 1}: members {now!r}, expected the one launched instance {launched!r}")
    assert len(launched) == 1, f"a desired capacity of 1 launched {len(launched)}: {launched!r}"
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", launched[0]), (
        f"the group lists member InstanceId {launched[0]!r}, not an instance id")

    def _ec2_view():
        found = ec2.describe_instances(InstanceIds=launched)["Reservations"]
        return [i for r in found for i in r["Instances"]]

    running = _wait_for(ctx, _ec2_view,
                        lambda xs: len(xs) == 1 and xs[0]["State"]["Name"] == "running",
                        "EC2 reports the group's instance running")
    assert running[0]["SubnetId"] == subnet, (
        f"the instance sits in a subnet other than the group's own: {running[0]['SubnetId']!r}")
    assert running[0]["InstanceType"] == _TYPE, (
        f"the instance type is {running[0]['InstanceType']!r}, expected {_TYPE!r}")

    after = _group(asg, label)
    assert after["DesiredCapacity"] == 1, (
        f"DesiredCapacity drifted to {after['DesiredCapacity']!r} once the instance launched")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
