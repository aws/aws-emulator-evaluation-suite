"""launch-instances-requested-capacity-is-weighted-units."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-instances-requested-capacity-is-weighted-units"
GROUP = "synchronous-launch"
SERVICES = ["autoscaling", "ec2"]

_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_KIND = "t3.micro"
_WEIGHT = 2
_NET = "10.143.0.0/16"
_SUBNET = "10.143.16.0/24"


def _shaped(value, prefix):
    """Assert ``value`` is an EC2 id of the form ``<prefix>-`` and 8 or 17 hex digits."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value), (
        f"expected a {prefix}- id, got {value!r}")
    return value


def _guard(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _drop_subnet(ec2, subnet_id):
    """Delete the subnet once no network interface of an ended instance remains in it."""
    stop = time.monotonic() + 600
    while ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"]:
        if time.monotonic() > stop:
            raise AssertionError(f"network interfaces still in subnet {subnet_id!r} after 600 s")
        time.sleep(2)
    ec2.delete_subnet(SubnetId=subnet_id)


def _zone_running(ec2, kind):
    """An available zone where EC2 offers ``kind``, by both catalogues."""
    offered = set()
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
        LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [kind]}]
    ):
        offered |= {o["Location"] for o in page["InstanceTypeOfferings"]}
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {kind}; offered in {sorted(offered)!r}"
    return zones[0]


def _wait_for(read, done, what, limit_s=240.0):
    """Re-read until ``done(value)``; raise with the last value when ``limit_s`` passes."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not settle within {limit_s:.0f} s; last {value!r}")
        time.sleep(2)


def _remove_group(asg, name):
    """Force-delete the group, if it exists, and wait until it no longer describes."""
    if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_for(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
        lambda groups: groups == [], f"deletion of group {name!r}", limit_s=900.0)


def _live_members(ec2, name):
    """Ids of pending or running instances EC2 holds with this group's name tag."""
    ids = set()
    for page in ec2.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "tag:aws:autoscaling:groupName", "Values": [name]},
        {"Name": "instance-state-name", "Values": ["pending", "running"]},
    ]):
        for res in page["Reservations"]:
            ids |= {i["InstanceId"] for i in res["Instances"]}
    return ids


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """With instance weights, LaunchInstances reads RequestedCapacity as capacity units: asking
    for two units of a type weighted 2 launches one instance, and desired capacity rises by two.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/launch-instances-synchronously.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-wli-")
    marker = [{"Key": "sim2real", "Value": name}]

    zone = _zone_running(ec2, _KIND)
    vpc_id = ec2.create_vpc(
        CidrBlock=_NET, TagSpecifications=[{"ResourceType": "vpc", "Tags": marker}]
    )["Vpc"]["VpcId"]
    _shaped(vpc_id, "vpc")
    ctx.on_cleanup(_guard(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET, AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": marker}],
    )["Subnet"]["SubnetId"]
    _shaped(subnet_id, "subnet")
    ctx.on_cleanup(_guard(lambda: _drop_subnet(ec2, subnet_id), "InvalidSubnetID.NotFound"))
    image = ssm.get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData={"ImageId": image},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": marker}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    _shaped(lt_id, "lt")
    ctx.on_cleanup(_guard(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                          "InvalidLaunchTemplateId.NotFound"))

    ctx.on_cleanup(lambda: _remove_group(asg, name))
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=4, DesiredCapacity=0,
        VPCZoneIdentifier=subnet_id,
        MixedInstancesPolicy={
            "LaunchTemplate": {
                "LaunchTemplateSpecification": {"LaunchTemplateId": lt_id, "Version": "$Default"},
                "Overrides": [{"InstanceType": _KIND, "WeightedCapacity": str(_WEIGHT)}],
            },
            "InstancesDistribution": {"OnDemandBaseCapacity": 0,
                                      "OnDemandPercentageAboveBaseCapacity": 100},
        },
        Tags=[{"Key": "sim2real", "Value": name, "PropagateAtLaunch": True}],
    )

    answer = asg.launch_instances(
        AutoScalingGroupName=name, RequestedCapacity=_WEIGHT, ClientToken=f"{name}-units")
    assert answer.get("Errors", []) == [], f"the launch reported errors: {answer.get('Errors')!r}"
    started = [_shaped(iid, "i") for batch in answer["Instances"] for iid in batch["InstanceIds"]]
    assert len(started) == 1, (
        f"{_WEIGHT} units of a type weighted {_WEIGHT} should be one instance; answer held "
        f"{len(started)}")
    assert [b["InstanceType"] for b in answer["Instances"]] == [_KIND], (
        f"answer types {[b.get('InstanceType') for b in answer['Instances']]!r}")

    held = _wait_for(lambda: _live_members(ec2, name), lambda ids: ids == set(started),
                     "EC2's instances for the group")
    assert held == set(started), "EC2 holds instances other than the one launched"

    group = _wait_for(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"][0],
        lambda g: {m["InstanceId"] for m in g["Instances"]} == set(started),
        "the group's member list")
    assert group["DesiredCapacity"] == _WEIGHT, (
        f"desired capacity is {group['DesiredCapacity']!r} after launching {_WEIGHT} units from 0")
    weights = [m.get("WeightedCapacity") for m in group["Instances"]]
    assert weights == [str(_WEIGHT)], f"member weights {weights!r}, override weight {_WEIGHT}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
