"""enter-standby-with-twenty-one-instance-ids-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enter-standby-with-twenty-one-instance-ids-rejected"
GROUP = "standby"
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


def _wait_until(read, ready, what: str, *, budget_s: float = 600.0):
    """Return ``read()`` once ``ready`` holds for it; raise naming ``what`` at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _group(asg, name: str) -> dict:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"describing {name!r} returned {len(groups)} groups"
    return groups[0]


def _states(asg, ids: list[str]) -> dict:
    found = asg.describe_auto_scaling_instances(InstanceIds=ids)["AutoScalingInstances"]
    return {i["InstanceId"]: i["LifecycleState"] for i in found}


def _delete_group(asg, name: str) -> None:
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_until(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
        lambda groups: groups == [],
        f"deletion of group {name} and its instance",
        budget_s=900.0,
    )


def _zone_subnet(ctx, ec2) -> str:
    """A subnet of the run's network in an available zone that offers the instance type."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    available = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    net = ctx.network()
    usable = [z for z in net.availability_zones if z in offered and z in available]
    assert usable, f"no zone of the network {net.availability_zones!r} offers {_TYPE}"
    return net.subnets[usable[0]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """EnterStandby naming 21 instances is refused for the count, while 20 pass the count and are
    refused for the 19 strangers among them; neither moves anything, and the one InService
    instance named alone enters Standby.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-quotas.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")

    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    marker = [{"Key": "sim2real", "Value": CHECK}]
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-stby-lt-"),
        LaunchTemplateData={
            "ImageId": ami,
            "InstanceType": _TYPE,
            "TagSpecifications": [
                {"ResourceType": "instance", "Tags": marker},
                {"ResourceType": "volume", "Tags": marker},
            ],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": marker}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
            "InvalidLaunchTemplateId.NotFound",
        )
    )

    group = ctx.unique_name("sim2real-stby-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"},
        MinSize=0,
        MaxSize=1,
        DesiredCapacity=1,
        VPCZoneIdentifier=_zone_subnet(ctx, ec2),
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_group(asg, group)))

    live = _wait_until(
        lambda: _group(asg, group),
        lambda g: any(i["LifecycleState"] == "InService" for i in g["Instances"]),
        "an InService instance in the group",
    )
    real = next(i["InstanceId"] for i in live["Instances"] if i["LifecycleState"] == "InService")

    # Well-formed ids the group never launched pad the request past the limit.
    padding = [f"i-{n:017x}" for n in range(1, 21)]
    too_many = [real, *padding]
    assert len(too_many) == 21, f"built {len(too_many)} ids, expected 21"

    got = _refusal(
        lambda: asg.enter_standby(
            AutoScalingGroupName=group, InstanceIds=too_many, ShouldDecrementDesiredCapacity=True
        )
    )
    want = (
        "ValidationError",
        "List exceeds the maximum number of instances to place into Standby. "
        "Please retry your request with fewer instances.",
    )
    assert got == want, f"EnterStandby with 21 ids gave {got!r}, expected {want!r}"

    # At the limit the count passes, so the refusal moves on to the ids themselves.
    at_limit = too_many[:20]
    got = _refusal(
        lambda: asg.enter_standby(
            AutoScalingGroupName=group, InstanceIds=at_limit, ShouldDecrementDesiredCapacity=True
        )
    )
    strangers = ", ".join(at_limit[1:])
    want = (
        "ValidationError",
        f"The instances {strangers} are not part of Auto Scaling group {group}.",
    )
    assert got == want, f"EnterStandby with 20 ids gave {got!r}, expected {want!r}"

    states = _states(asg, [real])
    assert states == {real: "InService"}, f"after the refused call the instance was {states!r}"
    assert _group(asg, group)["DesiredCapacity"] == 1, "the refused call changed DesiredCapacity"

    moved = asg.enter_standby(
        AutoScalingGroupName=group, InstanceIds=[real], ShouldDecrementDesiredCapacity=True
    )["Activities"]
    assert len(moved) == 1, f"EnterStandby of one instance returned {len(moved)} activities"

    states = _wait_until(
        lambda: _states(asg, [real]),
        lambda s: s.get(real) == "Standby",
        "the instance reaching Standby",
        budget_s=180.0,
    )
    assert states == {real: "Standby"}, f"the instance named alone ended {states!r}"
    desired = _group(asg, group)["DesiredCapacity"]
    assert desired == 0, f"DesiredCapacity after a decrementing standby was {desired!r}, expected 0"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
