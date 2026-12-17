"""scale-in-protected-instance-still-terminated-by-terminate-instance-in-group."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scale-in-protected-instance-still-terminated-by-terminate-instance-in-group"
GROUP = "protection"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"
_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    return max(5.0, min(want_s, left - 60.0))


def _until(read, done, what: str, cap_s: float):
    """Read until ``done(value)``; raise naming the last value when ``cap_s`` runs out."""
    deadline = time.monotonic() + cap_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {cap_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _ami(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "no Amazon Linux 2023 x86_64 image is published in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _zone(ec2) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    return usable[0]


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet, waiting out the interfaces a terminated instance still releases."""
    delay = 2.0
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _group_instances(ec2, group: str) -> list[str]:
    ids = []
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:aws:autoscaling:groupName", "Values": [group]}]
    )
    for page in pages:
        for res in page["Reservations"]:
            ids += [i["InstanceId"] for i in res["Instances"] if i["State"]["Name"] != "terminated"]
    return ids


def _delete_group(asg, ec2, group: str) -> None:
    """Force-delete the group, then wait until it and every instance it launched are gone."""
    found = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
    if found:
        asg.delete_auto_scaling_group(AutoScalingGroupName=group, ForceDelete=True)
    deadline = time.monotonic() + 900.0
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"group {group!r} still listed 900s after its force delete")
        time.sleep(2)
    left = _group_instances(ec2, group)
    if left:
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=left, WaiterConfig={"Delay": 2, "MaxAttempts": 300}
        )


def _estate(ctx, ec2, name: str, cidr: str) -> tuple[str, str]:
    """A tagged VPC, one subnet in a zone offering the type, and a launch template: (subnet, template)."""
    ami = _ami(ec2)
    zone = _zone(ec2)
    vpc_id = ec2.create_vpc(
        CidrBlock=f"{cidr}.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG + [{"Key": "Name", "Value": name}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock=f"{cidr}.1.0/24",
        AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: _delete_subnet(ec2, subnet_id), "InvalidSubnetID.NotFound")
    )
    template_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={
            "ImageId": ami,
            "InstanceType": _TYPE,
            "MetadataOptions": {"HttpTokens": "required"},
            "TagSpecifications": [
                {"ResourceType": "instance", "Tags": _TAG},
                {"ResourceType": "volume", "Tags": _TAG},
            ],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _TAG}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
            "InvalidLaunchTemplateId.NotFound",
        )
    )
    return subnet_id, template_id


def _create_group(ctx, asg, ec2, name: str, subnet_id: str, template_id: str, **extra) -> None:
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Default"},
        VPCZoneIdentifier=subnet_id,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
        **extra,
    )
    ctx.on_cleanup(lambda: _delete_group(asg, ec2, name))


def _group(asg, name: str) -> dict:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"][0]


def _in_service(ctx, asg, name: str, count: int) -> list[str]:
    """Wait until the group holds ``count`` InService members; their ids, sorted."""
    group = _until(
        lambda: _group(asg, name),
        lambda g: len([i for i in g["Instances"] if i["LifecycleState"] == "InService"]) == count,
        f"{count} InService member(s) in {name}",
        _cap(ctx, 600.0),
    )
    ids = sorted(i["InstanceId"] for i in group["Instances"])
    for iid in ids:
        assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"member id {iid!r} is not an instance id"
    return ids


def _ec2_state(ec2, instance_id: str) -> str:
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0][
        "State"
    ]["Name"]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Scale-in protection does not stop TerminateInstanceInAutoScalingGroup: a protected member
    is terminated in EC2, leaves the group, and the group's DesiredCapacity drops by one.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-instance-protection.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-xsvc-prt-")

    subnet_id, template_id = _estate(ctx, ec2, name, "10.72")
    _create_group(
        ctx, asg, ec2, name, subnet_id, template_id,
        MinSize=0, MaxSize=1, DesiredCapacity=1, NewInstancesProtectedFromScaleIn=True,
    )
    (instance_id,) = _in_service(ctx, asg, name, 1)

    rows = asg.describe_auto_scaling_instances(InstanceIds=[instance_id])["AutoScalingInstances"]
    assert len(rows) == 1, f"describing the member returned {len(rows)} rows"
    assert rows[0]["ProtectedFromScaleIn"] is True, (
        f"a member of a protected group reads ProtectedFromScaleIn={rows[0]['ProtectedFromScaleIn']!r}"
    )
    running = _ec2_state(ec2, instance_id)
    assert running == "running", f"EC2 reports the protected member as {running!r}"

    answer = asg.terminate_instance_in_auto_scaling_group(
        InstanceId=instance_id, ShouldDecrementDesiredCapacity=True
    )
    activity = answer["Activity"]
    assert activity["AutoScalingGroupName"] == name, (
        f"the termination activity names group {activity['AutoScalingGroupName']!r}"
    )
    assert activity["Description"] == f"Terminating EC2 instance: {instance_id}", (
        f"the termination activity reads {activity['Description']!r}"
    )

    desired = _group(asg, name)["DesiredCapacity"]
    assert desired == 0, f"terminating with decrement left DesiredCapacity at {desired!r}"

    final = _until(
        lambda: _ec2_state(ec2, instance_id),
        lambda s: s == "terminated",
        "the protected member terminated in EC2",
        _cap(ctx, 600.0),
    )
    assert final == "terminated", f"EC2 reports the protected member as {final!r}"
    group = _until(
        lambda: _group(asg, name),
        lambda g: not g["Instances"],
        "the group emptied",
        _cap(ctx, 300.0),
    )
    assert group["NewInstancesProtectedFromScaleIn"] is True, (
        f"the group's protection setting changed to {group['NewInstancesProtectedFromScaleIn']!r}"
    )
    gone = asg.describe_auto_scaling_instances(InstanceIds=[instance_id])["AutoScalingInstances"]
    assert gone == [], f"the terminated member is still described: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
