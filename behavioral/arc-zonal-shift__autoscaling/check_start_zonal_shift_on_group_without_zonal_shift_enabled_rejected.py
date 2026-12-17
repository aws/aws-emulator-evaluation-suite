"""start-zonal-shift-on-group-without-zonal-shift-enabled-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-zonal-shift-on-group-without-zonal-shift-enabled-rejected"
GROUP = "zonal-shift"
SERVICES = ["arc-zonal-shift", "autoscaling"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"
_REGISTER_BUDGET_S = 300
_GROUP_GONE_BUDGET_S = 600
_POLICY_ON = {"ZonalShiftEnabled": True, "ImpairedZoneHealthCheckBehavior": "ReplaceUnhealthy"}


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


def _until(ctx, probe, what: str, budget_s: float = _REGISTER_BUDGET_S):
    deadline = time.monotonic() + _cap(ctx, budget_s)
    while True:
        value = probe()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(2)


def _subnets(ctx, ec2, label: str) -> tuple[list[str], list[str]]:
    """A new VPC with a subnet in each of two zones offering the type: (subnet ids, zone ids)."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        (z["ZoneName"], z["ZoneId"])
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered and z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert len(zones) >= 2, f"fewer than two available zones offer {_INSTANCE_TYPE}: {zones!r}"
    for _name, zone_id in zones:
        assert re.fullmatch(r"[a-z]{3,6}\d+-az\d+", zone_id), (
            f"zone id has an unexpected form: {zone_id!r}"
        )
    marks = [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.62.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": marks}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc answered VpcId {vpc_id!r}"
    subnet_ids = []
    for index, (zone_name, _zone_id) in enumerate(zones[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=f"10.62.{index * 16}.0/20",
            AvailabilityZone=zone_name,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")
        )
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
            f"CreateSubnet answered SubnetId {subnet_id!r}"
        )
        subnet_ids.append(subnet_id)
    return subnet_ids, [zone_id for _name, zone_id in zones[:2]]


def _template(ctx, ec2, ssm, label: str) -> str:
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


def _drop_group(ctx, asg, name: str) -> None:
    """Force-delete a group, then wait until it no longer describes."""
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    deadline = time.monotonic() + _cap(ctx, _GROUP_GONE_BUDGET_S)
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name!r} still described after its delete")
        time.sleep(2)


def _group(ctx, asg, name: str, template_id: str, subnet_ids: list[str], policy) -> str:
    """Create an empty group, register its delete, and return its ARN."""
    extra = {"AvailabilityZoneImpairmentPolicy": policy} if policy else {}
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        MinSize=0,
        MaxSize=1,
        DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
        VPCZoneIdentifier=",".join(subnet_ids),
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
        **extra,
    )
    ctx.on_cleanup(lambda: _drop_group(ctx, asg, name))
    found = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(found) == 1, f"describing group {name!r} returned {len(found)} groups"
    arn = found[0]["AutoScalingGroupARN"]
    assert re.fullmatch(
        rf"arn:[^:]+:autoscaling:{re.escape(ctx.region)}:{ctx.account}:autoScalingGroup:"
        rf"[0-9a-f-]{{36}}:autoScalingGroupName/{re.escape(name)}",
        arn,
    ), f"group ARN has an unexpected form: {arn!r}"
    return arn


def _registered(arc, arn: str) -> bool:
    try:
        arc.get_managed_resource(resourceIdentifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AccessDeniedException":
            raise
        return False
    return True


def _active_shift_ids(arc, arn: str) -> set[str]:
    return {
        item["zonalShiftId"]
        for page in arc.get_paginator("list_zonal_shifts").paginate(status="ACTIVE")
        for item in page["items"]
        if item["resourceIdentifier"] == arn
    }


def _cancel_if_active(arc, arn: str, shift_id: str) -> None:
    """Cancel a shift this check started unless it already ended."""
    if shift_id in _active_shift_ids(arc, arn):
        arc.cancel_zonal_shift(zonalShiftId=shift_id)


def _start(ctx, arc, arn: str, zone_id: str, note: str) -> dict:
    shift = arc.start_zonal_shift(
        resourceIdentifier=arn, awayFrom=zone_id, expiresIn="15m", comment=note
    )
    ctx.on_cleanup(lambda sid=shift["zonalShiftId"]: _cancel_if_active(arc, arn, sid))
    return shift


def _refusal(ctx, arc, arn: str, zone_id: str, note: str) -> tuple[str, str]:
    """(code, message) of a refused StartZonalShift; an accepted one is cancelled and raises."""
    try:
        shift = _start(ctx, arc, arn, zone_id, note)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the shift was expected to be refused but was started: {shift!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """ARC refuses a zonal shift on an Auto Scaling group that has not enabled zonal shift, while a
    twin group with it enabled accepts one, and the refused group accepts one once it enables it.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-zonal-shift.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    asg = ctx.client("autoscaling")
    arc = ctx.client("arc-zonal-shift")
    label = ctx.unique_name("sim2real-xsvc-azr-")

    subnet_ids, zone_ids = _subnets(ctx, ec2, label)
    template_id = _template(ctx, ec2, ssm, label)
    on_name, off_name = f"{label}-on", f"{label}-off"
    on_arn = _group(ctx, asg, on_name, template_id, subnet_ids, _POLICY_ON)
    off_arn = _group(ctx, asg, off_name, template_id, subnet_ids, None)
    _until(ctx, lambda: _registered(arc, on_arn), "ARC to register the enabled group")

    refused = _refusal(ctx, arc, off_arn, zone_ids[0], "refused")
    assert refused == ("AccessDeniedException", "Requested resource is not available."), (
        f"starting a shift on the group without zonal shift gave {refused!r}"
    )
    assert _active_shift_ids(arc, off_arn) == set(), "a refused shift is listed as active"

    control = _start(ctx, arc, on_arn, zone_ids[0], "control")
    assert re.fullmatch(r"[A-Za-z0-9-]{6,36}", control["zonalShiftId"]), (
        f"zonal shift id has an unexpected form: {control['zonalShiftId']!r}"
    )
    assert (control["status"], control["resourceIdentifier"], control["awayFrom"]) == (
        "ACTIVE",
        on_arn,
        zone_ids[0],
    ), f"the enabled group's shift started as {control!r}"
    _until(
        ctx,
        lambda: control["zonalShiftId"] in _active_shift_ids(arc, on_arn),
        "the enabled group's shift to list as active",
    )

    asg.update_auto_scaling_group(
        AutoScalingGroupName=off_name, AvailabilityZoneImpairmentPolicy=_POLICY_ON
    )
    _until(ctx, lambda: _registered(arc, off_arn), "ARC to register the group once it enables")
    restored = _start(ctx, arc, off_arn, zone_ids[0], "restored")
    assert re.fullmatch(r"[A-Za-z0-9-]{6,36}", restored["zonalShiftId"]), (
        f"zonal shift id has an unexpected form: {restored['zonalShiftId']!r}"
    )
    assert restored["zonalShiftId"] != control["zonalShiftId"], (
        f"the second shift reused the first shift's id {restored['zonalShiftId']!r}"
    )
    assert (restored["status"], restored["resourceIdentifier"], restored["awayFrom"]) == (
        "ACTIVE",
        off_arn,
        zone_ids[0],
    ), f"the shift on the newly enabled group started as {restored!r}"

    for shift in (control, restored):
        ended = arc.cancel_zonal_shift(zonalShiftId=shift["zonalShiftId"])
        assert ended["status"] == "CANCELED", f"cancelling a shift answered {ended['status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
