"""update-group-with-a-subnet-outside-its-named-zones-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-group-with-a-subnet-outside-its-named-zones-rejected"
GROUP = "zone-validation"
SERVICES = ["autoscaling", "ec2"]

_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_GONE = ("InvalidVpcID.NotFound", "InvalidSubnetID.NotFound",
         "InvalidLaunchTemplateId.NotFound", "InvalidLaunchTemplateName.NotFoundException")


def _until(read, ok, what: str, limit_s: float, pause_s: float = 2.0):
    """Re-read until ``ok`` holds on the answer; raise naming ``what`` with the last answer."""
    stop = time.monotonic() + limit_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: not reached in {limit_s:.0f}s, last read {seen!r}")
        time.sleep(pause_s)


def _undo(fn):
    """A cleanup step that treats only the resource's own not-found codes as already done."""
    def step() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _GONE:
                raise
    return step


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _marks(kind: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]


def _two_zones(ec2) -> list[str]:
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"the region lists fewer than two available zones: {zones!r}"
    return zones[:2]


def _drop_group(ctx, name: str) -> None:
    """Force-delete the empty group and wait until it no longer describes."""
    scaling = ctx.client("autoscaling")
    try:
        scaling.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] != "ValidationError" or "not found" not in err.get("Message", ""):
            raise
    _until(lambda: scaling.describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"], lambda g: g == [],
        f"group {name} removed", 300.0, 5.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAutoScalingGroup naming one zone and a subnet EC2 places in another is refused and
    changes nothing; the same subnet with its own zone is then accepted.
    """
    ec2, scaling = ctx.client("ec2"), ctx.client("autoscaling")
    zone_a, zone_b = _two_zones(ec2)

    vpc_id = ec2.create_vpc(CidrBlock="10.74.0.0/16",
                            TagSpecifications=_marks("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id)))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned id {vpc_id!r}"
    sub_a = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.74.1.0/24", AvailabilityZone=zone_a,
                              TagSpecifications=_marks("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=sub_a)))
    assert re.fullmatch(r"subnet-[0-9a-f]+", sub_a), f"CreateSubnet returned id {sub_a!r}"
    sub_b = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.74.2.0/24", AvailabilityZone=zone_b,
                              TagSpecifications=_marks("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=sub_b)))
    assert re.fullmatch(r"subnet-[0-9a-f]+", sub_b), f"CreateSubnet returned id {sub_b!r}"
    placed = {s["SubnetId"]: s["AvailabilityZone"]
              for s in ec2.describe_subnets(SubnetIds=[sub_a, sub_b])["Subnets"]}
    assert placed == {sub_a: zone_a, sub_b: zone_b}, f"EC2 places the subnets as {placed!r}"

    lt_name = ctx.unique_name("sim2real-xsvc-zonechk-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={"ImageId": _IMAGE, "InstanceType": "t3.micro"},
        TagSpecifications=_marks("launch-template"))["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_launch_template(LaunchTemplateName=lt_name)))
    assert re.fullmatch(r"lt-[0-9a-f]+", lt_id), f"CreateLaunchTemplate returned id {lt_id!r}"

    name = ctx.unique_name("sim2real-xsvc-zonechk-")
    ctx.on_cleanup(lambda: _drop_group(ctx, name))
    scaling.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=0, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"},
        VPCZoneIdentifier=sub_a,
        Tags=[{"ResourceId": name, "ResourceType": "auto-scaling-group", "Key": "sim2real",
               "Value": CHECK, "PropagateAtLaunch": True}])

    def shape():
        g = scaling.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
        assert len(g) == 1, f"group {name} describes {len(g)} times"
        return sorted(g[0]["AvailabilityZones"]), g[0]["VPCZoneIdentifier"]

    assert shape() == ([zone_a], sub_a), f"the new group reads back as {shape()!r}"

    mismatched = {"AutoScalingGroupName": name, "AvailabilityZones": [zone_a],
                  "VPCZoneIdentifier": sub_b}
    got = _refusal(lambda: scaling.update_auto_scaling_group(**mismatched))
    assert got == ("ValidationError",
                   "The availability zones of the specified subnets and the Auto Scaling group do not match"), (
        f"a subnet in {zone_b} with zones [{zone_a}] was refused as {got!r}")
    after_refusal = shape()
    assert after_refusal == ([zone_a], sub_a), (
        f"the refused update still changed the group to {after_refusal!r}")

    scaling.update_auto_scaling_group(**dict(mismatched, AvailabilityZones=[zone_b]))
    moved = _until(shape, lambda s: s == ([zone_b], sub_b),
                   f"group {name} moves to the subnet's own zone", 60.0)
    assert moved == ([zone_b], sub_b), f"the accepted update reads back as {moved!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
