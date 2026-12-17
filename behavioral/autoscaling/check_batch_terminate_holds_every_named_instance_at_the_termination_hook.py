"""batch-terminate-holds-every-named-instance-at-the-termination-hook."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-terminate-holds-every-named-instance-at-the-termination-hook"
GROUP = "scaling-activities"
SERVICES = ["autoscaling"]

_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SIZE = "t3.micro"
_HOOK = "drain-before-exit"


def _until(ctx, read, ok, what, cap_s=600.0):
    """Re-read until ``ok`` holds; raises naming ``what`` and the last value when time runs out."""
    stop = time.monotonic() + max(60.0, min(cap_s, (ctx.time_left() or cap_s) - 120))
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} never happened; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _quiet_delete(call, missing_word):
    """Run a delete; only an answer whose message says the thing is gone counts as done."""
    try:
        call()
    except ClientError as exc:
        err = exc.response["Error"]
        if missing_word not in err["Message"] and not err["Code"].endswith("NotFoundException"):
            raise


def _placement(ctx, ec2):
    """A subnet of the run's network in an available zone that offers the instance size."""
    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_SIZE]}])["InstanceTypeOfferings"]}
    up = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]}
    zones = [z for z in net.availability_zones if z in offered and z in up]
    assert zones, f"no zone of the network offers {_SIZE}; offered {sorted(offered)!r}"
    return net.subnets[zones[0]]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A batch termination answers one activity per named instance and the termination hook holds
    each of them in Terminating:Wait until its own lifecycle action is completed.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-scaling-manually.html
    """
    asc = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    marker = [{"Key": "sim2real", "Value": CHECK}]
    subnet = _placement(ctx, ec2)

    template = ctx.unique_name("sim2real-bhook-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={
            "ImageId": ssm.get_parameter(Name=_AMI)["Parameter"]["Value"],
            "InstanceType": _SIZE,
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": marker}],
    )
    ctx.on_cleanup(lambda t=template: _quiet_delete(
        lambda: ec2.delete_launch_template(LaunchTemplateName=t), "does not exist"))

    group = ctx.unique_name("sim2real-bhook-asg-")
    asc.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=2, DesiredCapacity=2,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        VPCZoneIdentifier=subnet,
        LifecycleHookSpecificationList=[{
            "LifecycleHookName": _HOOK,
            "LifecycleTransition": "autoscaling:EC2_INSTANCE_TERMINATING",
            "HeartbeatTimeout": 900,
            "DefaultResult": "CONTINUE",
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )

    def members():
        found = asc.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
        assert len(found) == 1, f"the group lists {len(found)} times, expected once"
        return found[0]

    def drop(g=group):
        # Without the hook a forced delete terminates the instances at once instead of holding them.
        _quiet_delete(
            lambda: asc.delete_lifecycle_hook(AutoScalingGroupName=g, LifecycleHookName=_HOOK),
            "not found")
        _quiet_delete(
            lambda: asc.delete_auto_scaling_group(AutoScalingGroupName=g, ForceDelete=True),
            "not found")
        _until(ctx, lambda: asc.describe_auto_scaling_groups(AutoScalingGroupNames=[g])[
            "AutoScalingGroups"], lambda gs: not gs, f"deletion of group {g}", cap_s=900)

    ctx.on_cleanup(drop)

    ready = _until(ctx, lambda: members()["Instances"],
                   lambda ins: len(ins) == 2 and all(i["LifecycleState"] == "InService" for i in ins),
                   "both instances reaching InService")
    pair = sorted(i["InstanceId"] for i in ready)

    def states():
        return sorted((i["InstanceId"], i["LifecycleState"]) for i in members()["Instances"])

    answer = asc.terminate_instance_in_auto_scaling_group(
        InstanceIds=pair, AutoScalingGroupName=group, ShouldDecrementDesiredCapacity=True)
    described = sorted(a["Description"] for a in answer["Activities"])
    assert described == [f"Terminating EC2 instance: {i}" for i in pair], (
        f"the batch answered activities {described!r}"
    )
    assert "Activity" not in answer, "the batch answer also carried a single Activity"

    held = [(i, "Terminating:Wait") for i in pair]
    _until(ctx, states, lambda seen: seen == held, "both instances reaching Terminating:Wait")
    assert members()["DesiredCapacity"] == 0, (
        f"DesiredCapacity reads {members()['DesiredCapacity']!r} after decrementing 2 by 2"
    )

    first, second = pair
    asc.complete_lifecycle_action(
        AutoScalingGroupName=group, LifecycleHookName=_HOOK, InstanceId=first,
        LifecycleActionResult="CONTINUE")
    _until(ctx, states, lambda seen: seen == [(second, "Terminating:Wait")],
           "the released instance leaving while the other stays held")
    asc.complete_lifecycle_action(
        AutoScalingGroupName=group, LifecycleHookName=_HOOK, InstanceId=second,
        LifecycleActionResult="CONTINUE")
    _until(ctx, states, lambda seen: seen == [], "the second released instance leaving")
    ended = _until(
        ctx,
        lambda: sorted(
            i["State"]["Name"]
            for r in ec2.describe_instances(InstanceIds=pair)["Reservations"] for i in r["Instances"]
        ),
        lambda s: s == ["terminated", "terminated"], "both instances reaching terminated")
    assert ended == ["terminated", "terminated"], f"the released instances read {ended!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
