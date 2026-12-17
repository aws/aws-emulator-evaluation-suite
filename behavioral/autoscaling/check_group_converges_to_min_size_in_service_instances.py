"""group-converges-to-min-size-in-service-instances."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-converges-to-min-size-in-service-instances"
GROUP = "group-lifecycle"
SERVICES = ["autoscaling"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, wanted_s: float) -> float:
    left = ctx.time_left()
    cap = wanted_s if left is None else max(5.0, min(wanted_s, left - 90.0))
    return time.monotonic() + cap


def _wait_for(read, done, deadline: float, what: str):
    """Read until ``done(value)`` holds; raise naming the last value when the deadline passes."""
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(2)


def _groups_named(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _remove_group(asg, name: str) -> None:
    """Force-delete the group if it still exists and wait until no describe lists it."""
    if not _groups_named(asg, name):
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_for(
        lambda: _groups_named(asg, name),
        lambda groups: groups == [],
        time.monotonic() + 300,
        f"group {name} leaving DescribeAutoScalingGroups after its force delete",
    )


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A group created with MinSize 1 converges to exactly one InService, Healthy instance that EC2
    runs from the group's launch template and tags with the group's name.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-lifecycle.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    image_id = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"public AMI parameter held {image_id!r}"

    net = ctx.network()
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    available = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    subnets = [net.subnets[z] for z in net.availability_zones if z in offered and z in available]
    assert subnets, f"no zone of the run's network offers {_INSTANCE_TYPE}: {sorted(offered)!r}"

    template = ctx.unique_name("sim2real-asg-ready-lt-")
    created_lt = ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={
            "ImageId": image_id,
            "InstanceType": _INSTANCE_TYPE,
            "TagSpecifications": [
                {"ResourceType": "instance", "Tags": [{"Key": "sim2real", "Value": CHECK}]},
                {"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": CHECK}]},
            ],
        },
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_launch_template(LaunchTemplateName=template),
            "InvalidLaunchTemplateName.NotFoundException",
        )
    )
    template_id = created_lt["LaunchTemplate"]["LaunchTemplateId"]
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), f"launch template id was {template_id!r}"

    name = ctx.unique_name("sim2real-asg-ready-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
        MinSize=1,
        MaxSize=1,
        DesiredCapacity=1,
        VPCZoneIdentifier=",".join(subnets),
        HealthCheckGracePeriod=0,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _remove_group(asg, name))

    # The GroupInService condition: every listed group holds at least MinSize InService instances.
    def in_service(groups) -> bool:
        return bool(groups) and all(
            len([i for i in g["Instances"] if i["LifecycleState"] == "InService"]) >= g["MinSize"]
            for g in groups
        )

    groups = _wait_for(
        lambda: _groups_named(asg, name), in_service, _deadline(ctx, 600), "the group reaching MinSize"
    )
    assert len(groups) == 1, f"describing one name returned {len(groups)} groups"
    group = groups[0]
    instances = group["Instances"]
    assert len(instances) == 1, f"a 1/1/1 group holds {len(instances)} instances: {instances!r}"
    member = instances[0]
    assert (member["LifecycleState"], member["HealthStatus"]) == ("InService", "Healthy"), (
        f"the member is {member['LifecycleState']!r}/{member['HealthStatus']!r}"
    )
    assert member["LaunchTemplate"]["LaunchTemplateId"] == template_id, (
        f"the member names launch template {member['LaunchTemplate']!r}, not the group's"
    )
    assert member["InstanceType"] == _INSTANCE_TYPE, f"member type was {member['InstanceType']!r}"
    instance_id = member["InstanceId"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"member id was {instance_id!r}"

    # Independent read: EC2 runs that instance in one of the group's subnets, tagged with the group.
    reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    found = [i for r in reservations for i in r["Instances"]]
    assert len(found) == 1, f"EC2 described {len(found)} instances for the member id"
    instance = found[0]
    assert instance["State"]["Name"] == "running", f"EC2 state was {instance['State']['Name']!r}"
    assert instance["SubnetId"] in subnets, "the instance runs outside the group's subnets"
    assert instance["InstanceType"] == _INSTANCE_TYPE, f"EC2 type was {instance['InstanceType']!r}"
    ec2_tags = {t["Key"]: t["Value"] for t in instance.get("Tags", [])}
    assert ec2_tags.get("aws:autoscaling:groupName") == name, (
        f"aws:autoscaling:groupName tag was {ec2_tags.get('aws:autoscaling:groupName')!r}, not {name!r}"
    )

    by_instance = asg.describe_auto_scaling_instances(InstanceIds=[instance_id])
    rows = by_instance["AutoScalingInstances"]
    assert [(r["AutoScalingGroupName"], r["LifecycleState"]) for r in rows] == [(name, "InService")], (
        f"DescribeAutoScalingInstances answered {rows!r}"
    )

    _remove_group(asg, name)
    terminated = _wait_for(
        lambda: [
            i["State"]["Name"]
            for r in ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
            for i in r["Instances"]
        ],
        lambda states: states == ["terminated"],
        _deadline(ctx, 300),
        "the member's termination after the group's force delete",
    )
    assert terminated == ["terminated"], f"member state after delete was {terminated!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
