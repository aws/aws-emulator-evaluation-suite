"""override-image-id-is-the-ami-the-group-launches."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "override-image-id-is-the-ami-the-group-launches"
GROUP = "mixed-instances"
SERVICES = ['autoscaling', 'ec2', 'ssm']

_TEMPLATE_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_OVERRIDE_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-minimal-kernel-default-x86_64"
_TYPE = "t3.nano"
_EC2_GONE = ("InvalidVpcID.NotFound", "InvalidSubnetID.NotFound",
             "InvalidLaunchTemplateId.NotFound", "InvalidLaunchTemplateName.NotFoundException")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An instance launched for a mixed instances policy override that names an ImageId runs that
    AMI, not the one in the group's launch template.
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    base_ami, override_ami = _public_amis(ctx)
    assert base_ami != override_ami, f"both public AMI parameters resolve to {base_ami!r}"

    subnet = _network(ctx, ec2, "10.162.0.0/16", "10.162.8.0/24")
    template_id = _template(ctx, ec2, base_ami)
    group = ctx.unique_name("sim2real-behav-ovami-")
    launched: list[str] = []
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=1, DesiredCapacity=1,
        VPCZoneIdentifier=subnet,
        MixedInstancesPolicy={
            "LaunchTemplate": {
                "LaunchTemplateSpecification": {"LaunchTemplateId": template_id,
                                                "Version": "$Latest"},
                "Overrides": [{"InstanceType": _TYPE, "ImageId": override_ami}]},
            "InstancesDistribution": {"OnDemandBaseCapacity": 0,
                                      "OnDemandPercentageAboveBaseCapacity": 100}},
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}])
    ctx.on_cleanup(lambda: _drop_group(ctx, asg, ec2, group, launched))

    described = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
    overrides = described[0]["MixedInstancesPolicy"]["LaunchTemplate"]["Overrides"]
    assert [o.get("ImageId") for o in overrides] == [override_ami], (
        f"the group stores override image ids {[o.get('ImageId') for o in overrides]!r}")

    instance_id = _first_in_service(ctx, asg, group, launched)
    instance = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    assert instance["ImageId"] == override_ami, (
        f"the launched instance runs {instance['ImageId']!r}; the override names the other "
        f"public AMI and the template names {'that one' if instance['ImageId'] == base_ami else 'neither'}")
    assert instance["InstanceType"] == _TYPE, (
        f"the launched instance is a {instance['InstanceType']!r}, not the override's {_TYPE}")
    launched_from = asg.describe_auto_scaling_instances(
        InstanceIds=[instance_id])["AutoScalingInstances"]
    assert [i["AutoScalingGroupName"] for i in launched_from] == [group], (
        f"the instance is reported in groups {[i['AutoScalingGroupName'] for i in launched_from]!r}")


def _public_amis(ctx) -> tuple[str, str]:
    """The template's and the override's AMI, read from AWS public parameters."""
    found = ctx.client("ssm").get_parameters(Names=[_TEMPLATE_AMI, _OVERRIDE_AMI])
    values = {p["Name"]: p["Value"] for p in found["Parameters"]}
    assert set(values) == {_TEMPLATE_AMI, _OVERRIDE_AMI}, (
        f"public AMI parameters resolved {sorted(values)!r}, invalid {found['InvalidParameters']!r}")
    return values[_TEMPLATE_AMI], values[_OVERRIDE_AMI]


def _ignore_gone(fn, *codes: str) -> None:
    """Run one teardown call; only the resource's own not-found codes mean it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _labels(ctx, kind: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [
        {"Key": "sim2real", "Value": CHECK},
        {"Key": "Name", "Value": ctx.unique_name("sim2real-behav-ovami-")}]}]


def _network(ctx, ec2, vpc_cidr: str, subnet_cidr: str) -> str:
    """A VPC with one subnet in a zone that offers the instance type; returns the subnet id."""
    offers = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]
    zones = sorted(o["Location"] for o in offers)
    assert zones, f"no availability zone in {ctx.region} offers {_TYPE}"
    vpc = ec2.create_vpc(CidrBlock=vpc_cidr, TagSpecifications=_labels(ctx, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _ignore_gone(lambda: ec2.delete_vpc(VpcId=vpc), *_EC2_GONE))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned VpcId {vpc!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=subnet_cidr, AvailabilityZone=zones[0],
                               TagSpecifications=_labels(ctx, "subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _ignore_gone(lambda: ec2.delete_subnet(SubnetId=subnet), *_EC2_GONE))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), (
        f"CreateSubnet returned SubnetId {subnet!r}")
    return subnet


def _template(ctx, ec2, ami: str) -> str:
    data = {"ImageId": ami, "InstanceType": _TYPE,
            "TagSpecifications": _labels(ctx, "instance") + _labels(ctx, "volume")}
    made = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-behav-ovami-lt-"), LaunchTemplateData=data,
        TagSpecifications=_labels(ctx, "launch-template"))
    template_id = made["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _ignore_gone(
        lambda: ec2.delete_launch_template(LaunchTemplateId=template_id), *_EC2_GONE))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), (
        f"CreateLaunchTemplate returned LaunchTemplateId {template_id!r}")
    return template_id


def _deadline(ctx, wanted_s: float) -> float:
    left = ctx.time_left()
    cap = wanted_s if left is None else max(5.0, min(wanted_s, left - 120.0))
    return time.monotonic() + cap


def _first_in_service(ctx, asg, group: str, launched: list[str]) -> str:
    """The group's one instance once it is InService; every id seen is kept for teardown."""
    stop = _deadline(ctx, 600.0)
    seen = None
    while True:
        rows = asg.describe_auto_scaling_groups(
            AutoScalingGroupNames=[group])["AutoScalingGroups"][0]["Instances"]
        seen = rows
        for row in rows:
            if row["InstanceId"] not in launched:
                launched.append(row["InstanceId"])
        ready = [r["InstanceId"] for r in rows if r["LifecycleState"] == "InService"]
        if ready:
            assert re.fullmatch(r"i-[0-9a-f]{8,17}", ready[0]), (
                f"the group reports InService instance id {ready[0]!r}")
            return ready[0]
        if time.monotonic() > stop:
            raise AssertionError(f"no instance of the group reached InService; last rows {seen!r}")
        time.sleep(2)


def _drop_group(ctx, asg, ec2, group: str, launched: list[str]) -> None:
    """Force-delete the group, then wait until it is gone and every instance it launched is
    terminated, so the network and template are free to delete."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=group, ForceDelete=True)
    except ClientError as exc:
        # Auto Scaling answers a missing group with a ValidationError; confirm it is absent.
        listed = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])
        if exc.response["Error"]["Code"] != "ValidationError" or listed["AutoScalingGroups"]:
            raise
    stop = _deadline(ctx, 900.0)
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]:
        if time.monotonic() > stop:
            raise AssertionError(f"group {group} still listed after its forced delete")
        time.sleep(2)
    if launched:
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=list(launched), WaiterConfig={"Delay": 2, "MaxAttempts": 300})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
