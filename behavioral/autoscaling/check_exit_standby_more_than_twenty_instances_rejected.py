"""exit-standby-more-than-twenty-instances-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "exit-standby-more-than-twenty-instances-rejected"
GROUP = "standby"
SERVICES = ["autoscaling"]

_AL2023 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"


def _guarded(undo, *gone_codes):
    """A cleanup that treats only ``gone_codes`` as already deleted and raises anything else."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises with what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _deadline(ctx, cap_s):
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else max(5.0, min(cap_s, left - 30.0)))


def _wait_for(ctx, read, ready, what, cap_s=600.0):
    """Read until ``ready(value)``; raise naming the last value when the deadline passes."""
    end = _deadline(ctx, cap_s)
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen; last read {value!r}")
        time.sleep(2)


def _group(asg, name):
    found = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    return found[0] if found else None


def _remove_group(ctx, asg, name):
    """Force-delete the group and wait until it is no longer listed, its instances terminated."""
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_for(ctx, lambda: _group(asg, name), lambda g: g is None, f"deletion of {name!r}", 900.0)


def _states(asg, name):
    group = _group(asg, name) or {}
    return {i["InstanceId"]: i["LifecycleState"] for i in group.get("Instances", [])}


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ExitStandby naming 21 instances is refused with ValidationError and leaves the standby
    instance and desired capacity as they were; naming that one instance alone returns it.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_ExitStandby.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network {net.availability_zones!r} offers {_TYPE}"
    subnet = net.subnets[zones[0]]

    image = ssm.get_parameter(Name=_AL2023)["Parameter"]["Value"]
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-xsb21-lt-"),
        LaunchTemplateData={"ImageId": image, "InstanceType": _TYPE},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_guarded(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                            "InvalidLaunchTemplateId.NotFound"))

    name = ctx.unique_name("sim2real-xsb21-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "1"},
        MinSize=0, MaxSize=1, DesiredCapacity=1,
        VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _remove_group(ctx, asg, name))

    running = _wait_for(ctx, lambda: _states(asg, name),
                        lambda s: len(s) == 1 and set(s.values()) == {"InService"},
                        "the first instance reaching InService")
    instance = next(iter(running))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance), f"the group lists instance id {instance!r}"

    asg.enter_standby(AutoScalingGroupName=name, InstanceIds=[instance],
                      ShouldDecrementDesiredCapacity=True)
    _wait_for(ctx, lambda: _states(asg, name), lambda s: s == {instance: "Standby"},
              "the instance reaching Standby")

    # Instance ids of the documented shape that this run never launched.
    unknown = [f"i-0{n:016x}" for n in range(1, 21)]
    over = _refusal(lambda: asg.exit_standby(AutoScalingGroupName=name,
                                             InstanceIds=[instance] + unknown))
    at = _refusal(lambda: asg.exit_standby(AutoScalingGroupName=name,
                                           InstanceIds=[instance] + unknown[:19]))
    assert over == (
        "ValidationError",
        "List exceeds the maximum number of instances to move out of Standby. "
        "Please retry your request with fewer instances.",
    ), f"ExitStandby naming 21 instances gave {over!r}"
    # At exactly 20 ids the count passes and membership is what refuses the request.
    assert at == (
        "ValidationError",
        f"The instances {', '.join(unknown[:19])} are not part of Auto Scaling group {name}.",
    ), f"ExitStandby naming 20 instances gave {at!r}"

    held = _group(asg, name)
    held_states = {i["InstanceId"]: i["LifecycleState"] for i in held.get("Instances", [])}
    assert (held_states, held["DesiredCapacity"]) == ({instance: "Standby"}, 0), (
        f"after the refusals the group holds {held_states!r} at desired {held['DesiredCapacity']!r}"
    )

    moved = asg.exit_standby(AutoScalingGroupName=name, InstanceIds=[instance])["Activities"]
    assert len(moved) == 1, f"ExitStandby of the one standby instance gave {len(moved)} activities"
    _wait_for(ctx, lambda: _states(asg, name), lambda s: s == {instance: "InService"},
              "the instance returning to InService")
    back = _group(asg, name)
    assert back["DesiredCapacity"] == 1, (
        f"desired capacity is {back['DesiredCapacity']!r} after the instance left standby"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
