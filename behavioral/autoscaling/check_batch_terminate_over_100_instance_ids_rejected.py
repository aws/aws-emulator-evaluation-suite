"""batch-terminate-over-100-instance-ids-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-terminate-over-100-instance-ids-rejected"
GROUP = "scaling-activities"
SERVICES = ["autoscaling"]

_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SIZE = "t3.micro"
_CAP = 100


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


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A batch termination names at most 100 instance IDs: 101 is refused on the count alone, 100
    passes it and is refused whole for its unmanaged IDs, and neither request touches the member.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-scaling-manually.html
    """
    asc = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    marker = [{"Key": "sim2real", "Value": CHECK}]
    subnet = _placement(ctx, ec2)

    template = ctx.unique_name("sim2real-bterm-lt-")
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

    group = ctx.unique_name("sim2real-bterm-asg-")
    asc.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=1, DesiredCapacity=1,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )

    def members():
        found = asc.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
        assert len(found) == 1, f"the group lists {len(found)} times, expected once"
        return found[0]

    def drop(g=group):
        _quiet_delete(
            lambda: asc.delete_auto_scaling_group(AutoScalingGroupName=g, ForceDelete=True),
            "not found")
        _until(ctx, lambda: asc.describe_auto_scaling_groups(AutoScalingGroupNames=[g])[
            "AutoScalingGroups"], lambda gs: not gs, f"deletion of group {g}", cap_s=900)

    ctx.on_cleanup(drop)

    ready = _until(ctx, lambda: members()["Instances"],
                   lambda ins: len(ins) == 1 and ins[0]["LifecycleState"] == "InService",
                   "the member reaching InService")
    member = ready[0]["InstanceId"]
    # Well-formed IDs no group manages; the member leads every batch.
    strangers = [f"i-0{n:016x}" for n in range(1, _CAP + 1)]

    def untouched(stage):
        now = members()
        assert now["DesiredCapacity"] == 1, (
            f"after {stage} DesiredCapacity reads {now['DesiredCapacity']!r}, expected 1"
        )
        assert [(i["InstanceId"], i["LifecycleState"]) for i in now["Instances"]] == [
            (member, "InService")], f"after {stage} the member reads {now['Instances']!r}"

    over = [member] + strangers
    assert len(over) == _CAP + 1, f"built {len(over)} IDs"
    got = _refused(lambda: asc.terminate_instance_in_auto_scaling_group(
        InstanceIds=over, AutoScalingGroupName=group, ShouldDecrementDesiredCapacity=True))
    want = ("ValidationError",
            f"1 validation error detected: Value '[{', '.join(over)}]' at 'instanceIds' failed to "
            f"satisfy constraint: Member must have length less than or equal to {_CAP}", 400)
    assert got == want, f"a batch of {len(over)} IDs answered {got!r}, expected {want!r}"
    untouched("the 101-ID batch")

    at_cap = [member] + strangers[: _CAP - 1]
    got = _refused(lambda: asc.terminate_instance_in_auto_scaling_group(
        InstanceIds=at_cap, AutoScalingGroupName=group, ShouldDecrementDesiredCapacity=True))
    want = ("ValidationError",
            f"The instances {', '.join(strangers[: _CAP - 1])} are not part of Auto Scaling group "
            f"{group}.", 400)
    assert got == want, f"a batch of {len(at_cap)} IDs answered {got!r}, expected {want!r}"
    untouched("the 100-ID batch")

    done = asc.terminate_instance_in_auto_scaling_group(
        InstanceIds=[member], AutoScalingGroupName=group, ShouldDecrementDesiredCapacity=True)
    described = [a["Description"] for a in done["Activities"]]
    assert described == [f"Terminating EC2 instance: {member}"], (
        f"the one-ID batch answered activities {described!r}"
    )
    _until(ctx, lambda: members()["Instances"], lambda ins: ins == [],
           "the member leaving the group")
    assert members()["DesiredCapacity"] == 0, "the accepted batch did not decrement capacity"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
