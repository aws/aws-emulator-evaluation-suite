"""launch-instances-without-a-zone-on-a-multi-zone-group-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-instances-without-a-zone-on-a-multi-zone-group-rejected"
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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """LaunchInstances naming neither a zone nor a subnet on a group spanning two zones is refused
    with ValidationError and launches nothing; naming one group subnet launches into it.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/launch-instances-synchronously.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    net = ctx.network()

    zones = _zones_offering(ctx, ec2)[:2]
    subnets = [net.subnets[z["ZoneName"]] for z in zones]
    group = _group(ctx, ec2, asg, subnets)

    code, msg = _refusal(lambda: asg.launch_instances(
        AutoScalingGroupName=group,
        RequestedCapacity=1,
        ClientToken=ctx.unique_name("sim2real-token-"),
    ))
    expected = (
        "ValidationError",
        "You must specify 1 of either AvailabilityZones, AvailabilityZoneIds, or Subnets",
    )
    assert (code, msg) == expected, f"refusal was {(code, msg)!r}, expected {expected!r}"

    after = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"][0]
    assert (after["DesiredCapacity"], after["Instances"]) == (0, []), (
        f"the refused launch left desired {after['DesiredCapacity']!r}, members {after['Instances']!r}"
    )
    assert _live_members(ec2, group) == [], "EC2 shows an instance from the refused launch"

    resp = asg.launch_instances(
        AutoScalingGroupName=group,
        RequestedCapacity=1,
        ClientToken=ctx.unique_name("sim2real-token-"),
        SubnetIds=[subnets[1]],
    )
    assert resp.get("Errors", []) == [], f"the control launch reported errors: {resp.get('Errors')!r}"
    collections = resp["Instances"]
    assert [c["SubnetId"] for c in collections] == [subnets[1]], f"control collections {collections!r}"
    reported_zone = (collections[0].get("AvailabilityZone"), collections[0].get("AvailabilityZoneId"))
    assert reported_zone == (zones[1]["ZoneName"], zones[1]["ZoneId"]), (
        f"the control launch reported zone {reported_zone!r}, "
        f"expected {(zones[1]['ZoneName'], zones[1]['ZoneId'])!r}"
    )
    ids = collections[0]["InstanceIds"]
    assert len(ids) == 1, f"the control launch returned instance ids {ids!r}"
    assert re.fullmatch(r"i-[0-9a-f]{17}", ids[0]), f"the control instance id is shaped {ids[0]!r}"
    described = _described(ec2, ids[0])
    placed = (described["SubnetId"], described["Placement"]["AvailabilityZone"])
    assert placed == (subnets[1], zones[1]["ZoneName"]), (
        f"the control instance is in {placed!r}, expected {(subnets[1], zones[1]['ZoneName'])!r}"
    )
    members = _until(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"][0],
        lambda g: [i["InstanceId"] for i in g["Instances"]] == ids,
        f"group {group} listing the control instance as its member",
    )
    assert members["Instances"][0]["AvailabilityZone"] == zones[1]["ZoneName"], (
        f"the group places its member in {members['Instances'][0]['AvailabilityZone']!r}, "
        f"expected {zones[1]['ZoneName']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
