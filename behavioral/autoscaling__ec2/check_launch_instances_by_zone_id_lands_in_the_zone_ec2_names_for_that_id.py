"""launch-instances-by-zone-id-lands-in-the-zone-ec2-names-for-that-id."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-instances-by-zone-id-lands-in-the-zone-ec2-names-for-that-id"
GROUP = "synchronous-provisioning"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what: str, budget_s: float = 300.0):
    """Poll ``read`` until ``done`` holds on its answer; raise naming ``what`` otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {got!r}")
        time.sleep(2)


def _zones_offering(ctx, ec2) -> list[dict]:
    """Available zones of the run's network that offer the instance type, as EC2 describes them."""
    net = ctx.network()
    offered = {
        o["Location"]
        for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )
        for o in page["InstanceTypeOfferings"]
    }
    zones = ec2.describe_availability_zones(
        Filters=[
            {"Name": "state", "Values": ["available"]},
            {"Name": "zone-name", "Values": list(net.availability_zones)},
        ]
    )["AvailabilityZones"]
    usable = sorted((z for z in zones if z["ZoneName"] in offered), key=lambda z: z["ZoneName"])
    assert len(usable) >= 2, f"need two network zones offering {_TYPE}; usable were {usable!r}"
    return usable


def _delete_group(asg, name: str) -> None:
    """Force-delete the group if it still exists, then wait until it no longer lists."""
    if asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _until(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
        lambda groups: groups == [],
        f"group {name} being deleted",
        budget_s=900.0,
    )


def _group(ctx, ec2, asg, subnets: list[str]) -> str:
    """A launch-template group over ``subnets`` at zero capacity, torn down with its instances."""
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    tag = [{"Key": "sim2real", "Value": CHECK}]
    lt_name = ctx.unique_name("sim2real-xsvc-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={
            "ImageId": ami,
            "InstanceType": _TYPE,
            "TagSpecifications": [
                {"ResourceType": "instance", "Tags": tag},
                {"ResourceType": "volume", "Tags": tag},
            ],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tag}],
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=lt_name),
                             "InvalidLaunchTemplateName.NotFoundException"))
    name = ctx.unique_name("sim2real-xsvc-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateName": lt_name, "Version": "$Latest"},
        MinSize=0,
        MaxSize=2,
        DesiredCapacity=0,
        VPCZoneIdentifier=",".join(subnets),
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(asg, name))
    return name


def _live_members(ec2, group: str) -> list[dict]:
    """The group's instances EC2 describes in any state but terminated."""
    pages = ec2.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "tag:aws:autoscaling:groupName", "Values": [group]},
        {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped",
                                                   "shutting-down"]},
    ])
    return [i for page in pages for r in page["Reservations"] for i in r["Instances"]]


def _described(ec2, instance_id: str) -> dict:
    """EC2's description of ``instance_id``, polled until it lists."""
    return _until(
        lambda: [i for r in ec2.describe_instances(
            Filters=[{"Name": "instance-id", "Values": [instance_id]}])["Reservations"]
            for i in r["Instances"]],
        lambda found: len(found) == 1,
        f"EC2 describing instance {instance_id}",
    )[0]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """LaunchInstances given only a zone id launches into the zone that DescribeAvailabilityZones
    names for that id, in the group's subnet there, and answers with both the id and the name.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/launching-instances-synchronous-provisioning.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    net = ctx.network()

    zones = _zones_offering(ctx, ec2)[:2]
    name_of = {z["ZoneId"]: z["ZoneName"] for z in zones}
    for z in zones:
        assert re.fullmatch(rf"{re.escape(ctx.region)}[a-z]", z["ZoneName"]), f"zone name {z!r}"
        assert z["RegionName"] == ctx.region, f"zone {z['ZoneName']!r} names region {z['RegionName']!r}"
    assert len(name_of) == 2, f"two zones share one zone id: {zones!r}"
    subnet_by_zone = {z["ZoneName"]: net.subnets[z["ZoneName"]] for z in zones}
    target_id = zones[1]["ZoneId"]
    target_name = name_of[target_id]

    group = _group(ctx, ec2, asg, list(subnet_by_zone.values()))
    resp = asg.launch_instances(
        AutoScalingGroupName=group,
        RequestedCapacity=1,
        ClientToken=ctx.unique_name("sim2real-token-"),
        AvailabilityZoneIds=[target_id],
    )
    assert resp.get("Errors", []) == [], f"LaunchInstances reported launch errors: {resp.get('Errors')!r}"
    assert len(resp["Instances"]) == 1, f"expected one instance collection, got {resp['Instances']!r}"
    launched = resp["Instances"][0]
    assert (launched.get("AvailabilityZoneId"), launched.get("AvailabilityZone")) == (
        target_id, target_name), (
        f"answer placed the launch in {launched.get('AvailabilityZoneId')!r}/"
        f"{launched.get('AvailabilityZone')!r}, expected {target_id!r}/{target_name!r}"
    )
    ids = launched["InstanceIds"]
    assert len(ids) == 1 and re.fullmatch(r"i-[0-9a-f]{17}", ids[0]), f"instance ids were {ids!r}"

    described = _described(ec2, ids[0])
    placed = (described["Placement"]["AvailabilityZone"], described["SubnetId"])
    assert placed == (target_name, subnet_by_zone[target_name]), (
        f"EC2 places the instance in {placed!r}; zone id {target_id!r} names "
        f"{target_name!r} with group subnet {subnet_by_zone[target_name]!r}"
    )
    subnet = ec2.describe_subnets(SubnetIds=[described["SubnetId"]])["Subnets"][0]
    assert subnet["AvailabilityZoneId"] == target_id, (
        f"the instance's subnet sits in zone id {subnet['AvailabilityZoneId']!r}, expected {target_id!r}"
    )

    _delete_group(asg, group)
    assert _live_members(ec2, group) == [], "instances of the deleted group are still live"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
