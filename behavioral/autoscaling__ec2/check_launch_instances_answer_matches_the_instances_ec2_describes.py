"""launch-instances-answer-matches-the-instances-ec2-describes."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-instances-answer-matches-the-instances-ec2-describes"
GROUP = "synchronous-launch"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CIDR = "10.91.0.0/16"
_SUBNET_CIDR = "10.91.4.0/24"
_ASKED = 2


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _first_zone_offering_type(ec2):
    """An available zone that offers the instance type, by both catalogues."""
    offered = set()
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    ):
        offered.update(o["Location"] for o in page["InstanceTypeOfferings"])
    names = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert names, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    return names[0]


def _delete_group_and_wait(asg, name):
    """Force-delete the group, then wait until it no longer describes (its instances are gone)."""
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    deadline = time.monotonic() + 900
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name!r} still described 900 s after its force delete")
        time.sleep(2)


def _instances_tagged_for(ec2, group):
    """Every non-terminated EC2 instance carrying the group's aws:autoscaling:groupName tag."""
    found = {}
    for page in ec2.get_paginator("describe_instances").paginate(
        Filters=[
            {"Name": "tag:aws:autoscaling:groupName", "Values": [group]},
            {"Name": "instance-state-name", "Values": ["pending", "running"]},
        ]
    ):
        for reservation in page["Reservations"]:
            for inst in reservation["Instances"]:
                found[inst["InstanceId"]] = inst
    return found


def _until(read, settled, what, budget_s=180.0):
    """Poll ``read()`` until ``settled(value)``; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled in {budget_s:.0f} s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """LaunchInstances returns the ids, type and zone of what it launched; EC2 holds exactly those
    instances for the group, in that subnet and zone, and the group's desired capacity counts them.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/launching-instances-synchronous-provisioning.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ssm = ctx.client("ssm")
    group = ctx.unique_name("sim2real-xsvc-lia-")
    owner = [{"Key": "sim2real", "Value": group}]

    zone = _first_zone_offering_type(ec2)
    vpc = ec2.create_vpc(
        CidrBlock=_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": owner}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": owner}],
    )["Subnet"]
    subnet_id = subnet["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))

    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    template_id = ec2.create_launch_template(
        LaunchTemplateName=group,
        LaunchTemplateData={"ImageId": image, "InstanceType": _TYPE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": owner}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                             "InvalidLaunchTemplateId.NotFound"))

    asg.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=_ASKED, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
        VPCZoneIdentifier=subnet_id,
        Tags=[{"Key": "sim2real", "Value": group, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group_and_wait(asg, group))

    # A single-zone group needs no zone or subnet in the request.
    token = f"{group}-launch"
    answer = asg.launch_instances(
        AutoScalingGroupName=group, RequestedCapacity=_ASKED, ClientToken=token
    )
    assert answer["AutoScalingGroupName"] == group, f"answer names group {answer.get('AutoScalingGroupName')!r}"
    assert answer["ClientToken"] == token, f"answer carries token {answer.get('ClientToken')!r}, sent {token!r}"
    assert answer.get("Errors", []) == [], f"launch reported errors: {answer.get('Errors')!r}"
    collections = answer["Instances"]
    assert len(collections) == 1, f"expected one instance collection, got {collections!r}"
    batch = collections[0]
    assert batch["InstanceType"] == _TYPE, f"answer type {batch.get('InstanceType')!r}, template has {_TYPE!r}"
    assert batch["SubnetId"] == subnet_id, "answer names a subnet other than the group's only subnet"
    assert batch["AvailabilityZone"] == zone, f"answer zone {batch.get('AvailabilityZone')!r}, subnet is in {zone!r}"
    assert batch["AvailabilityZoneId"] == subnet["AvailabilityZoneId"], (
        f"answer zone id {batch.get('AvailabilityZoneId')!r}, EC2 places the subnet in "
        f"{subnet['AvailabilityZoneId']!r}"
    )
    assert batch["MarketType"] == "on-demand", f"answer market type {batch.get('MarketType')!r}"
    launched = batch["InstanceIds"]
    for iid in launched:
        assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"launched id has no instance-id shape: {iid!r}"
    assert len(set(launched)) == _ASKED, f"asked for {_ASKED} instances, answer holds {len(set(launched))} ids"

    held = _until(
        lambda: _instances_tagged_for(ec2, group),
        lambda found: set(found) == set(launched),
        "the EC2 instances tagged for the group",
    )
    for iid, inst in held.items():
        assert inst["InstanceType"] == _TYPE, f"EC2 runs a {inst['InstanceType']!r}, answer said {_TYPE!r}"
        assert inst["Placement"]["AvailabilityZone"] == zone, (
            f"EC2 places the instance in {inst['Placement']['AvailabilityZone']!r}, answer said {zone!r}"
        )
        assert inst["SubnetId"] == subnet_id and inst["VpcId"] == vpc, "EC2 puts the instance outside the group's subnet"
        assert inst["ImageId"] == image, "EC2 runs an image other than the template's"
        ec2_tags = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
        assert ec2_tags.get("aws:ec2launchtemplate:id") == template_id, (
            f"instance is not marked as launched from the group's template: {sorted(ec2_tags)!r}"
        )
        assert ec2_tags.get("sim2real") == group, f"propagated tag missing on the instance: {sorted(ec2_tags)!r}"

    described = _until(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"][0],
        lambda g: {i["InstanceId"] for i in g["Instances"]} == set(launched),
        "the group's member list",
    )
    assert described["DesiredCapacity"] == _ASKED, (
        f"desired capacity {described['DesiredCapacity']!r} after launching {_ASKED} from 0"
    )
    for member in described["Instances"]:
        assert member["AvailabilityZone"] == zone, f"group lists a member in {member['AvailabilityZone']!r}"
        assert member["InstanceType"] == _TYPE, f"group lists a member of type {member['InstanceType']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
