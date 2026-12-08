"""set-desired-capacity-honoring-cooldown-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-desired-capacity-honoring-cooldown-rejected"
GROUP = "scaling-activities"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_TAG_KEY = "check"
# A cooldown far longer than the check, so it still runs when the refused call is sent.
_COOLDOWN_S = 3600
_INSTANCE_ID = re.compile(r"^i-[0-9a-f]{8,17}$")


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
    """SetDesiredCapacity with HonorCooldown is refused with ScalingActivityInProgress while the
    group's cooldown runs after a launch, leaving capacity unchanged; without it the same size applies.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-scaling-cooldowns.html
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
        CidrBlock="10.65.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": label}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_network_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "VPC"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.65.8.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_network_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "subnet"))

    template = ctx.unique_name("sim2real-cool-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={
            "ImageId": ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"],
            "InstanceType": _TYPE,
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": label}],
    )
    ctx.on_cleanup(lambda n=template: ec2.delete_launch_template(LaunchTemplateName=n))

    group = ctx.unique_name("sim2real-cool-asg-")
    held["group"] = group
    asc.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=1, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        VPCZoneIdentifier=subnet_id,
        DefaultCooldown=_COOLDOWN_S,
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
    launched = _poll(
        ctx,
        lambda: asc.describe_auto_scaling_groups(AutoScalingGroupNames=[group])[
            "AutoScalingGroups"][0]["Instances"],
        lambda ins: len(ins) == 1 and ins[0]["LifecycleState"] == "InService",
        "the launched instance reaching InService",
    )
    instance_id = launched[0]["InstanceId"]
    assert _INSTANCE_ID.match(instance_id), f"instance id has an unexpected shape: {instance_id!r}"
    _poll(
        ctx,
        lambda: asc.describe_scaling_activities(AutoScalingGroupName=group)["Activities"],
        lambda acts: len(acts) == 1 and acts[0]["StatusCode"] == "Successful",
        "the launch activity finishing",
    )

    code, message, status = _refusal(lambda: asc.set_desired_capacity(
        AutoScalingGroupName=group, DesiredCapacity=0, HonorCooldown=True
    ))
    assert (code, message) == (
        "ScalingActivityInProgress", "Scaling activity  is in progress and blocks this action"
    ), f"an honored-cooldown resize during the cooldown answered {(code, message)!r}"
    assert status == 400, f"the refusal carried HTTP status {status!r}"

    kept = asc.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"][0]
    assert kept["DesiredCapacity"] == 1, (
        f"the refused resize changed DesiredCapacity to {kept['DesiredCapacity']!r}"
    )
    assert [(i["InstanceId"], i["LifecycleState"]) for i in kept["Instances"]] == [
        (instance_id, "InService")
    ], f"the refused resize touched the instance: {kept['Instances']!r}"
    acts = asc.describe_scaling_activities(AutoScalingGroupName=group)["Activities"]
    assert len(acts) == 1, f"the refused resize started an activity: {acts!r}"

    asc.set_desired_capacity(AutoScalingGroupName=group, DesiredCapacity=0, HonorCooldown=False)
    emptied = _poll(
        ctx,
        lambda: asc.describe_auto_scaling_groups(AutoScalingGroupNames=[group])[
            "AutoScalingGroups"][0],
        lambda g: not g["Instances"],
        "the group shrinking to zero after the resize that ignores the cooldown",
    )
    assert emptied["DesiredCapacity"] == 0, f"DesiredCapacity reads {emptied['DesiredCapacity']!r}"
    _poll(
        ctx,
        lambda: asc.describe_scaling_activities(AutoScalingGroupName=group)["Activities"],
        lambda a: len(a) == 2 and all(x["StatusCode"] == "Successful" for x in a),
        "the launch and the terminate activity both reading Successful",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
