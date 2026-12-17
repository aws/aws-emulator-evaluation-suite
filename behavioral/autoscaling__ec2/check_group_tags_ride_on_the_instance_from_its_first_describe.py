"""group-tags-ride-on-the-instance-from-its-first-describe."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-tags-ride-on-the-instance-from-its-first-describe"
GROUP = "launch-tagging"
SERVICES = ["autoscaling", "ec2"]

_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_KIND = "t3.micro"
_NET = "10.144.0.0/16"
_SUBNET = "10.144.24.0/24"


def _shaped(value, prefix):
    """Assert ``value`` is an EC2 id of the form ``<prefix>-`` and 8 or 17 hex digits."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value), (
        f"expected a {prefix}- id, got {value!r}")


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


def _first_sight(ec2, iid):
    """The instance from the first DescribeInstances that knows its id."""
    def read():
        try:
            return ec2.describe_instances(InstanceIds=[iid])["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            return None

    found = _wait_for(read, lambda r: bool(r), f"the first describe of instance {iid!r}")
    return found[0]["Instances"][0]


def _keyed(pairs):
    return {t["Key"]: t["Value"] for t in pairs or []}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A group tags its instances as EC2 creates them: the first describe of a launched instance
    already holds the propagated group tags, with the group's value over the template's for a
    shared key, while the root volume keeps only the template's volume tags.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-tagging.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-tgc-")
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
        LaunchTemplateName=name,
        LaunchTemplateData={
            "ImageId": image, "InstanceType": _KIND,
            "TagSpecifications": [
                {"ResourceType": "instance",
                 "Tags": [{"Key": "tier", "Value": "from-template"},
                          {"Key": "origin", "Value": "from-template"}]},
                {"ResourceType": "volume",
                 "Tags": [{"Key": "disk", "Value": "from-template"}, *marker]},
            ],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": marker}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    _shaped(lt_id, "lt")
    ctx.on_cleanup(_guard(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                          "InvalidLaunchTemplateId.NotFound"))

    ctx.on_cleanup(lambda: _remove_group(asg, name))
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=1, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Default"},
        VPCZoneIdentifier=subnet_id,
        Tags=[
            {"Key": "sim2real", "Value": name, "PropagateAtLaunch": True},
            {"Key": "tier", "Value": "from-group", "PropagateAtLaunch": True},
            {"Key": "kept-on-group", "Value": "only", "PropagateAtLaunch": False},
        ],
    )

    answer = asg.launch_instances(
        AutoScalingGroupName=name, RequestedCapacity=1, ClientToken=f"{name}-one")
    assert answer.get("Errors", []) == [], f"the launch reported errors: {answer.get('Errors')!r}"
    started = [iid for batch in answer["Instances"] for iid in batch["InstanceIds"]]
    assert len(started) == 1, f"asked for one instance, the answer held {len(started)}"
    iid = started[0]
    _shaped(iid, "i")

    seen = _first_sight(ec2, iid)
    on_instance = _keyed(seen.get("Tags"))
    want = {
        "sim2real": name,
        "tier": "from-group",
        "origin": "from-template",
        "aws:autoscaling:groupName": name,
    }
    missing = {k: v for k, v in want.items() if on_instance.get(k) != v}
    assert missing == {}, (
        f"first describe (state {seen['State']['Name']!r}) lacks or differs on {missing!r}; "
        f"it held {on_instance!r}")
    assert "kept-on-group" not in on_instance, (
        f"a tag set PropagateAtLaunch false reached the instance: {on_instance!r}")

    def root_volume_tags():
        vols = ec2.describe_volumes(
            Filters=[{"Name": "attachment.instance-id", "Values": [iid]}])["Volumes"]
        return [_keyed(v.get("Tags")) for v in vols]

    vols = _wait_for(root_volume_tags, lambda v: len(v) == 1 and v[0].get("disk"),
                     "the root volume's tags")
    on_volume = vols[0]
    only = {"disk": "from-template", "sim2real": name}
    assert on_volume == only, (
        f"the root volume should hold exactly the template's volume tags {only!r}; "
        f"it held {on_volume!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
