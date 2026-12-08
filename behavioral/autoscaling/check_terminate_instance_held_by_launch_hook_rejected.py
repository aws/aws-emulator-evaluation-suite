"""terminate-instance-held-by-launch-hook-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminate-instance-held-by-launch-hook-rejected"
GROUP = "scaling-activities"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_TAG_KEY = "check"
_HOOK = "hold-launch"
_INSTANCE_ID = re.compile(r"^i-[0-9a-f]{8,17}$")
_ACTIVITY_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_MSG_HEAD = "Activity "
_MSG_TAIL = " is in progress."


def _refusal(fn):
    """``(code, message, status)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _poll(ctx, read, done, what, *, floor_s=30.0, cap_s=420.0):
    """Read until ``done(value)``; a wait that runs out raises with the last value."""
    deadline = time.monotonic() + max(floor_s, min(cap_s, ctx.time_left() - 60))
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Terminating an instance whose launch activity a lifecycle hook still holds is refused with
    ScalingActivityInProgress naming that activity; once the hook is completed the same call works.
    """
    asc = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    label = [{"Key": _TAG_KEY, "Value": CHECK}, {"Key": "Name", "Value": ctx.unique_name()}]
    held = {"group": None}

    def _network_teardown(undo, kind):
        def _go():
            if held["group"] is not None:
                raise AssertionError(
                    f"{kind} left in place: Auto Scaling group {held['group']} was not confirmed gone"
                )
            pause = 2.0
            for _ in range(10):
                try:
                    undo()
                    return
                except ClientError as exc:
                    code = exc.response["Error"]["Code"]
                    if code.endswith(".NotFound"):
                        return
                    if code != "DependencyViolation":
                        raise
                time.sleep(pause)
                pause = min(pause * 2, 30.0)
            raise AssertionError(f"{kind} still has dependents after 10 deletes")
        return _go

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

    vpc_id = ec2.create_vpc(
        CidrBlock="10.64.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": label}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_network_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "VPC"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.64.8.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_network_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "subnet"))

    template = ctx.unique_name("sim2real-hold-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={
            "ImageId": ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"],
            "InstanceType": _TYPE,
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": label}],
    )
    ctx.on_cleanup(lambda n=template: ec2.delete_launch_template(LaunchTemplateName=n))

    group = ctx.unique_name("sim2real-hold-asg-")
    held["group"] = group
    asc.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=1, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        VPCZoneIdentifier=subnet_id,
        LifecycleHookSpecificationList=[{
            "LifecycleHookName": _HOOK,
            "LifecycleTransition": "autoscaling:EC2_INSTANCE_LAUNCHING",
            "HeartbeatTimeout": 900,
            "DefaultResult": "ABANDON",
        }],
        Tags=[{"Key": _TAG_KEY, "Value": CHECK, "PropagateAtLaunch": True}],
    )

    def _drop_group(n=group):
        try:
            asc.delete_auto_scaling_group(AutoScalingGroupName=n, ForceDelete=True)
        except ClientError as exc:
            err = exc.response["Error"]
            if not (err["Code"] == "ValidationError" and "not found" in err["Message"]):
                raise
        _poll(ctx, lambda: asc.describe_auto_scaling_groups(AutoScalingGroupNames=[n])[
            "AutoScalingGroups"], lambda gs: not gs, f"deletion of group {n}", floor_s=300, cap_s=900)
        _poll(ctx, lambda: [
            i["InstanceId"]
            for r in ec2.describe_instances(Filters=[
                {"Name": "tag:aws:autoscaling:groupName", "Values": [n]},
                {"Name": "instance-state-name",
                 "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]},
            ])["Reservations"] for i in r["Instances"]
        ], lambda live: not live, f"termination of the instances of group {n}", floor_s=300, cap_s=900)
        held["group"] = None

    ctx.on_cleanup(_drop_group)

    asc.set_desired_capacity(AutoScalingGroupName=group, DesiredCapacity=1)
    waiting = _poll(
        ctx,
        lambda: asc.describe_auto_scaling_groups(AutoScalingGroupNames=[group])[
            "AutoScalingGroups"][0]["Instances"],
        lambda ins: len(ins) == 1 and ins[0]["LifecycleState"] == "Pending:Wait",
        "the launched instance reaching Pending:Wait",
    )
    instance_id = waiting[0]["InstanceId"]
    assert _INSTANCE_ID.match(instance_id), f"instance id has an unexpected shape: {instance_id!r}"

    activities = asc.describe_scaling_activities(AutoScalingGroupName=group)["Activities"]
    running = [a for a in activities if a["StatusCode"] not in ("Successful", "Failed", "Cancelled")]
    assert len(running) == 1, f"expected one unfinished launch activity, got {activities!r}"
    activity_id = running[0]["ActivityId"]
    assert _ACTIVITY_ID.match(activity_id), f"activity id has an unexpected shape: {activity_id!r}"

    def _terminate():
        return asc.terminate_instance_in_auto_scaling_group(
            InstanceId=instance_id, ShouldDecrementDesiredCapacity=True
        )

    code, message, status = _refusal(_terminate)
    assert code == "ScalingActivityInProgress", f"terminating the held instance answered {code!r}"
    assert message.startswith(_MSG_HEAD) and message.endswith(_MSG_TAIL), (
        f"the refusal message does not read 'Activity <id> is in progress.': {message!r}"
    )
    assert message[len(_MSG_HEAD):-len(_MSG_TAIL)] == activity_id, (
        f"the refusal names an activity other than the held launch: {message!r}"
    )
    assert status == 400, f"the refusal carried HTTP status {status!r}"

    seen = asc.describe_auto_scaling_instances(InstanceIds=[instance_id])["AutoScalingInstances"]
    assert [(i["InstanceId"], i["LifecycleState"]) for i in seen] == [(instance_id, "Pending:Wait")], (
        f"the refused termination moved the instance: {seen!r}"
    )
    after = asc.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"][0]
    assert after["DesiredCapacity"] == 1, (
        f"the refused termination changed DesiredCapacity to {after['DesiredCapacity']!r}"
    )

    asc.complete_lifecycle_action(
        LifecycleHookName=_HOOK, AutoScalingGroupName=group,
        LifecycleActionResult="CONTINUE", InstanceId=instance_id,
    )
    _poll(
        ctx,
        lambda: asc.describe_scaling_activities(AutoScalingGroupName=group)["Activities"],
        lambda acts: any(a["ActivityId"] == activity_id and a["StatusCode"] == "Successful"
                         for a in acts),
        "the launch activity finishing once the hook was completed",
    )
    in_service = asc.describe_auto_scaling_instances(InstanceIds=[instance_id])["AutoScalingInstances"]
    assert [i["LifecycleState"] for i in in_service] == ["InService"], (
        f"after its launch finished the instance reads {in_service!r}"
    )

    accepted = _terminate()["Activity"]
    assert accepted["ActivityId"] != activity_id and _ACTIVITY_ID.match(accepted["ActivityId"]), (
        f"the accepted termination returned activity {accepted['ActivityId']!r}"
    )
    shrunk = _poll(
        ctx,
        lambda: asc.describe_auto_scaling_groups(AutoScalingGroupNames=[group])[
            "AutoScalingGroups"][0],
        lambda g: g["DesiredCapacity"] == 0 and not g["Instances"],
        "the group shrinking to zero after the accepted termination",
    )
    assert shrunk["DesiredCapacity"] == 0, f"DesiredCapacity reads {shrunk['DesiredCapacity']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
