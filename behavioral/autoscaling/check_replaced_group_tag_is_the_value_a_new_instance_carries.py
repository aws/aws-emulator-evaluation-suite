"""replaced-group-tag-is-the-value-a-new-instance-carries."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replaced-group-tag-is-the-value-a-new-instance-carries"
GROUP = "tagging"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"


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


def _wait_for(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _retry_dependency(fn, *, attempts: int = 8) -> None:
    """Run a network delete, backing off while a just-terminated instance still holds the subnet."""
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 20))


def _network(ctx, ec2) -> str:
    """A fresh VPC with one subnet in a zone that offers the instance type; returns the subnet id."""
    label = [{"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(
        CidrBlock="10.64.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": label}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(
        lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc)), "InvalidVpcID.NotFound"))
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.64.1.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(
        lambda: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet)),
        "InvalidSubnetID.NotFound"))
    return subnet


def _template(ctx, ec2, ssm) -> str:
    """A launch template for the smallest general-purpose instance on the current Amazon Linux."""
    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    name = ctx.unique_name("sim2real-tagrep-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": image, "InstanceType": _TYPE},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=name),
                             "InvalidLaunchTemplateName.NotFoundException"))
    return name


def _groups(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _delete_group(asg, name: str) -> None:
    """Force-delete the group and wait until it, and so its instances, are gone."""
    if not _groups(asg, name):
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_for(lambda: _groups(asg, name), lambda g: g == [], budget_s=900,
              what="deleting the Auto Scaling group")


def _group_tags(asg, name: str, key: str) -> list:
    pages = asg.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "auto-scaling-group", "Values": [name]},
                 {"Name": "key", "Values": [key]}])
    return [t for page in pages for t in page["Tags"]]


def _tag(group: str, key: str, value: str, propagate: bool) -> dict:
    return {"ResourceId": group, "ResourceType": "auto-scaling-group", "Key": key,
            "Value": value, "PropagateAtLaunch": propagate}


def _untag(asg, group: str, *keys: str) -> None:
    """Remove the check's own keys from the group while it still exists."""
    if _groups(asg, group):
        asg.delete_tags(Tags=[{"ResourceId": group, "ResourceType": "auto-scaling-group", "Key": k}
                              for k in keys])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateOrUpdateTags on an existing key replaces its value and PropagateAtLaunch in place, and
    an instance launched afterwards carries the replacement value, not the first one.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_CreateOrUpdateTags.html
    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-tagging.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    subnet = _network(ctx, ec2)
    template = _template(ctx, ec2, ssm)
    name = ctx.unique_name("sim2real-tagrep-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=0,
        MaxSize=1,
        DesiredCapacity=0,
        VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(asg, name))

    asg.create_or_update_tags(Tags=[_tag(name, "stage", "first-value", False),
                                    _tag(name, "unpropagated", "stays-on-group", False)])
    ctx.on_cleanup(lambda: _untag(asg, name, "stage", "unpropagated"))
    _wait_for(lambda: _group_tags(asg, name, "stage"),
              lambda t: [(x["Value"], x["PropagateAtLaunch"]) for x in t] == [("first-value", False)],
              budget_s=60, what="the first stage tag appearing")

    asg.create_or_update_tags(Tags=[_tag(name, "stage", "second-value", True)])
    ctx.on_cleanup(lambda: _untag(asg, name, "stage"))
    replaced = _wait_for(
        lambda: _group_tags(asg, name, "stage"),
        lambda t: [(x["Value"], x["PropagateAtLaunch"]) for x in t] == [("second-value", True)],
        budget_s=60, what="the stage tag being replaced")
    assert len(replaced) == 1, f"the key appears {len(replaced)} times after the replace: {replaced!r}"

    on_group = {t["Key"]: t["Value"] for t in _groups(asg, name)[0]["Tags"]}
    assert on_group.get("stage") == "second-value", (
        f"DescribeAutoScalingGroups shows stage={on_group.get('stage')!r}, expected 'second-value'")
    assert on_group.get("unpropagated") == "stays-on-group", (
        f"the untouched tag reads {on_group.get('unpropagated')!r} after replacing another key")

    asg.set_desired_capacity(AutoScalingGroupName=name, DesiredCapacity=1)
    members = _wait_for(lambda: _groups(asg, name)[0]["Instances"], lambda i: len(i) == 1,
                        budget_s=600, what="the group launching its instance")
    instance = members[0]["InstanceId"]

    def instance_tags():
        found = ec2.describe_instances(InstanceIds=[instance])["Reservations"]
        return {t["Key"]: t["Value"] for r in found for i in r["Instances"] for t in i.get("Tags", [])}

    seen = _wait_for(instance_tags, lambda t: "aws:autoscaling:groupName" in t and "stage" in t,
                     budget_s=300, what="the launched instance showing its group tags")
    assert seen["aws:autoscaling:groupName"] == name, (
        f"the instance names group {seen['aws:autoscaling:groupName']!r}, expected {name!r}")
    assert seen["stage"] == "second-value", (
        f"the launched instance carries stage={seen['stage']!r}, expected the replacement 'second-value'")
    assert "unpropagated" not in seen, (
        f"a tag with PropagateAtLaunch false reached the instance: {seen.get('unpropagated')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
