"""group-zonal-shift-policy-registers-with-arc-and-disabling-it-deregisters."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-zonal-shift-policy-registers-with-arc-and-disabling-it-deregisters"
GROUP = "zonal-shift"
SERVICES = ["arc-zonal-shift", "autoscaling"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"
_REGISTER_BUDGET_S = 300
_GROUP_GONE_BUDGET_S = 600


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 30.0))


def _two_zone_subnets(ctx, ec2, label: str) -> list[str]:
    """A fresh VPC with one subnet in each of two zones that offer the instance type."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered and z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert len(zones) >= 2, f"fewer than two available zones offer {_INSTANCE_TYPE}: {zones!r}"
    marks = [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": marks}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc answered VpcId {vpc_id!r}"
    subnet_ids = []
    for index, zone in enumerate(zones[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=f"10.61.{index * 16}.0/20",
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")
        )
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
            f"CreateSubnet answered SubnetId {subnet_id!r}"
        )
        subnet_ids.append(subnet_id)
    return subnet_ids


def _launch_template(ctx, ec2, ssm, label: str) -> str:
    image_id = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    marks = [{"Key": "sim2real", "Value": CHECK}]
    template_id = ec2.create_launch_template(
        LaunchTemplateName=label,
        LaunchTemplateData={
            "ImageId": image_id,
            "InstanceType": _INSTANCE_TYPE,
            "TagSpecifications": [
                {"ResourceType": "instance", "Tags": marks},
                {"ResourceType": "volume", "Tags": marks},
            ],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": marks}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
            "InvalidLaunchTemplateId.NotFound",
        )
    )
    assert re.fullmatch(r"lt-[0-9a-f]{8,17}", template_id), (
        f"CreateLaunchTemplate answered LaunchTemplateId {template_id!r}"
    )
    return template_id


def _remove_group(ctx, asg, name: str) -> None:
    """Force-delete the group and wait until it no longer describes, so its subnets can go."""
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    deadline = time.monotonic() + _cap(ctx, _GROUP_GONE_BUDGET_S)
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name!r} still described after its delete")
        time.sleep(2)


def _managed_resource(arc, arn: str):
    """The ARC managed resource for ``arn``, or (code, message) of the refusal for one ARC lacks."""
    try:
        return arc.get_managed_resource(resourceIdentifier=arn)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] != "AccessDeniedException":
            raise
        return (err["Code"], err.get("Message"))


def _listed_arns(arc) -> set[str]:
    return {
        item["arn"]
        for page in arc.get_paginator("list_managed_resources").paginate()
        for item in page["items"]
        if "arn" in item
    }


def _until(ctx, probe, what: str, budget_s: float = _REGISTER_BUDGET_S):
    deadline = time.monotonic() + _cap(ctx, budget_s)
    while True:
        value = probe()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """Enabling zonal shift on an Auto Scaling group registers it as an ARC managed resource,
    and turning the policy off deregisters it, so ARC refuses to read the group again.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-zonal-shift.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    asg = ctx.client("autoscaling")
    arc = ctx.client("arc-zonal-shift")
    label = ctx.unique_name("sim2real-xsvc-azs-")

    subnet_ids = _two_zone_subnets(ctx, ec2, label)
    template_id = _launch_template(ctx, ec2, ssm, label)

    asg.create_auto_scaling_group(
        AutoScalingGroupName=label,
        MinSize=0,
        MaxSize=1,
        DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
        VPCZoneIdentifier=",".join(subnet_ids),
        AvailabilityZoneImpairmentPolicy={
            "ZonalShiftEnabled": True,
            "ImpairedZoneHealthCheckBehavior": "IgnoreUnhealthy",
        },
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _remove_group(ctx, asg, label))

    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[label])["AutoScalingGroups"]
    assert len(groups) == 1, f"describing the new group returned {len(groups)} groups"
    group_arn = groups[0]["AutoScalingGroupARN"]
    assert re.fullmatch(
        rf"arn:[^:]+:autoscaling:{re.escape(ctx.region)}:{ctx.account}:autoScalingGroup:"
        rf"[0-9a-f-]{{36}}:autoScalingGroupName/{re.escape(label)}",
        group_arn,
    ), f"group ARN has an unexpected form: {group_arn!r}"
    policy = groups[0].get("AvailabilityZoneImpairmentPolicy")
    assert policy == {
        "ZonalShiftEnabled": True,
        "ImpairedZoneHealthCheckBehavior": "IgnoreUnhealthy",
    }, f"group describes its impairment policy as {policy!r}"

    registered = _until(
        ctx,
        lambda: (lambda r: r if isinstance(r, dict) else None)(_managed_resource(arc, group_arn)),
        "ARC to register the group as a managed resource",
    )
    assert registered["arn"] == group_arn, f"ARC names the resource {registered['arn']!r}"
    assert registered["name"] == label, f"ARC names the resource {registered.get('name')!r}"
    assert registered["zonalShifts"] == [], (
        f"a group no shift was started on carries shifts {registered['zonalShifts']!r}"
    )
    _until(
        ctx,
        lambda: group_arn in _listed_arns(arc),
        "the group to appear in ListManagedResources",
    )

    asg.update_auto_scaling_group(
        AutoScalingGroupName=label,
        AvailabilityZoneImpairmentPolicy={"ZonalShiftEnabled": False},
    )
    after = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[label])["AutoScalingGroups"]
    assert "AvailabilityZoneImpairmentPolicy" not in after[0], (
        f"a group with zonal shift off still describes {after[0]['AvailabilityZoneImpairmentPolicy']!r}"
    )

    gone = _until(
        ctx,
        lambda: (lambda r: r if isinstance(r, tuple) else None)(_managed_resource(arc, group_arn)),
        "ARC to deregister the group",
    )
    assert gone == ("AccessDeniedException", "Requested resource is not available."), (
        f"reading the deregistered group from ARC gave {gone!r}"
    )
    _until(
        ctx,
        lambda: group_arn not in _listed_arns(arc),
        "the group to leave ListManagedResources",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
