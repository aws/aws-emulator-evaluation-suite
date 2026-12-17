"""launch-instances-reports-the-ids-type-and-zone-that-ec2-describes."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-instances-reports-the-ids-type-and-zone-that-ec2-describes"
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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """LaunchInstances into one named zone answers with the instance id, type, zone, zone id and
    subnet that EC2 then describes for that instance, and the group counts it as a member.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/launch-instances-synchronously.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ssm = ctx.client("ssm")
    net = ctx.network()

    first, second = _zones_offering(ctx, ec2)[:2]
    subnet_by_zone = {first["ZoneName"]: net.subnets[first["ZoneName"]],
                      second["ZoneName"]: net.subnets[second["ZoneName"]]}
    target = second

    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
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

    group = ctx.unique_name("sim2real-xsvc-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateName": lt_name, "Version": "$Latest"},
        MinSize=0,
        MaxSize=2,
        DesiredCapacity=0,
        VPCZoneIdentifier=",".join(subnet_by_zone.values()),
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(asg, group))

    token = ctx.unique_name("sim2real-token-")
    resp = asg.launch_instances(
        AutoScalingGroupName=group,
        RequestedCapacity=1,
        ClientToken=token,
        AvailabilityZones=[target["ZoneName"]],
    )
    assert resp.get("Errors", []) == [], f"LaunchInstances reported launch errors: {resp.get('Errors')!r}"
    assert resp["AutoScalingGroupName"] == group, f"answer named group {resp['AutoScalingGroupName']!r}"
    assert resp["ClientToken"] == token, f"answer echoed token {resp['ClientToken']!r}, sent {token!r}"
    collections = resp["Instances"]
    assert len(collections) == 1, f"expected one instance collection, got {collections!r}"
    launched = collections[0]
    ids = launched["InstanceIds"]
    assert len(ids) == 1 and re.fullmatch(r"i-[0-9a-f]{17}", ids[0]), f"instance ids were {ids!r}"
    instance_id = ids[0]
    reported = {k: launched.get(k) for k in
                ("InstanceType", "AvailabilityZone", "AvailabilityZoneId", "SubnetId")}
    expected = {
        "InstanceType": _TYPE,
        "AvailabilityZone": target["ZoneName"],
        "AvailabilityZoneId": target["ZoneId"],
        "SubnetId": subnet_by_zone[target["ZoneName"]],
    }
    assert reported == expected, f"LaunchInstances reported {reported!r}, expected {expected!r}"

    described = _until(
        lambda: [i for r in ec2.describe_instances(
            Filters=[{"Name": "instance-id", "Values": [instance_id]}])["Reservations"]
            for i in r["Instances"]],
        lambda found: len(found) == 1,
        f"EC2 describing instance {instance_id}",
    )[0]
    placed_subnet = ec2.describe_subnets(SubnetIds=[described["SubnetId"]])["Subnets"][0]
    seen = {
        "InstanceType": described["InstanceType"],
        "AvailabilityZone": described["Placement"]["AvailabilityZone"],
        "AvailabilityZoneId": placed_subnet["AvailabilityZoneId"],
        "SubnetId": described["SubnetId"],
    }
    assert seen == expected, (
        f"EC2 describes the instance as {seen!r}; LaunchInstances reported {reported!r}"
    )
    tags_on = {t["Key"]: t["Value"] for t in described.get("Tags", [])}
    assert tags_on.get("aws:autoscaling:groupName") == group, (
        f"the instance's aws:autoscaling:groupName tag is {tags_on.get('aws:autoscaling:groupName')!r}, "
        f"expected {group!r}"
    )

    members = _until(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"][0],
        lambda g: [i["InstanceId"] for i in g["Instances"]] == [instance_id],
        f"group {group} listing {instance_id} as its member",
    )
    member = members["Instances"][0]
    assert member["AvailabilityZone"] == target["ZoneName"], (
        f"the group places its member in {member['AvailabilityZone']!r}, expected {target['ZoneName']!r}"
    )
    assert members["DesiredCapacity"] == 1, (
        f"after launching one instance the desired capacity is {members['DesiredCapacity']!r}, expected 1"
    )

    _delete_group(asg, group)
    final = _until(
        lambda: [i for r in ec2.describe_instances(
            Filters=[{"Name": "instance-id", "Values": [instance_id]}])["Reservations"]
            for i in r["Instances"]],
        lambda found: len(found) == 1 and found[0]["State"]["Name"] == "terminated",
        f"instance {instance_id} terminating with its group",
        budget_s=600.0,
    )
    assert final[0]["State"]["Name"] == "terminated", f"instance state {final[0]['State']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
