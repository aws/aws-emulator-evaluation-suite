"""repeat-terminate-of-instance-in-terminating-wait-returns-the-held-activity."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repeat-terminate-of-instance-in-terminating-wait-returns-the-held-activity"
GROUP = "scaling-activities"
SERVICES = ["autoscaling"]

_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SIZE = "t3.micro"
_HOOK = "keep-for-drain"


def _refused(call):
    """``(code, message, status)`` of the refusal ``call`` meets; an accepted call raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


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
    """Terminating an instance a termination hook already holds in Terminating:Wait answers the
    held activity again: no second activity, no second decrement, and the sibling keeps serving.
    """
    asc = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    marker = [{"Key": "sim2real", "Value": CHECK}]
    subnet = _placement(ctx, ec2)

    template = ctx.unique_name("sim2real-twait-lt-")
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

    group = ctx.unique_name("sim2real-twait-asg-")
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
    instance, sibling = sorted(i["InstanceId"] for i in ready)

    def states():
        return sorted((i["InstanceId"], i["LifecycleState"]) for i in members()["Instances"])

    first = asc.terminate_instance_in_auto_scaling_group(
        InstanceId=instance, ShouldDecrementDesiredCapacity=True)
    assert first["Activity"]["Description"] == f"Terminating EC2 instance: {instance}", (
        f"the accepted termination described itself as {first['Activity']['Description']!r}"
    )
    held_activity = first["Activity"]["ActivityId"]
    held = sorted([(instance, "Terminating:Wait"), (sibling, "InService")])
    _until(ctx, states, lambda seen: seen == held, "the instance reaching Terminating:Wait")

    again = asc.terminate_instance_in_auto_scaling_group(
        InstanceId=instance, ShouldDecrementDesiredCapacity=True)
    assert again["Activity"]["ActivityId"] == held_activity, (
        "the repeated termination answered an activity other than the held one"
    )
    assert again["Activity"]["Description"] == f"Terminating EC2 instance: {instance}", (
        f"the repeated termination described itself as {again['Activity']['Description']!r}"
    )

    after = members()
    assert after["DesiredCapacity"] == 1, (
        f"DesiredCapacity reads {after['DesiredCapacity']!r}; one decrement from 2 gives 1"
    )
    assert states() == held, f"the repeated request moved the instances: {states()!r}"
    terminations = [
        a["ActivityId"]
        for a in asc.describe_scaling_activities(AutoScalingGroupName=group)["Activities"]
        if a["Description"] == f"Terminating EC2 instance: {instance}"
    ]
    assert terminations == [held_activity], (
        f"expected only the first termination activity, found {len(terminations)}"
    )

    asc.complete_lifecycle_action(
        AutoScalingGroupName=group, LifecycleHookName=_HOOK, InstanceId=instance,
        LifecycleActionResult="CONTINUE")
    _until(ctx, states, lambda seen: seen == [(sibling, "InService")],
           "the released instance leaving the group")
    _until(
        ctx,
        lambda: ec2.describe_instances(InstanceIds=[instance])["Reservations"][0]["Instances"][0][
            "State"]["Name"],
        lambda s: s == "terminated", "the released instance reaching terminated")
    assert members()["DesiredCapacity"] == 1, "releasing the hook changed the desired capacity"

    got = _refused(lambda: asc.terminate_instance_in_auto_scaling_group(
        InstanceId=instance, ShouldDecrementDesiredCapacity=True))
    gone = ("ValidationError",
            f"Instance Id not found - No managed instance found for instance ID: {instance}", 400)
    assert got == gone, f"terminating the departed instance answered {got!r}, expected {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
