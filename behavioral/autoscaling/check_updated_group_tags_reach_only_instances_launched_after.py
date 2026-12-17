"""updated-group-tags-reach-only-instances-launched-after."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "updated-group-tags-reach-only-instances-launched-after"
GROUP = "tags"
SERVICES = ["autoscaling"]

_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SIZE = "t3.micro"
_WATCHED = ("release", "owner-team", "group-only")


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
    """CreateOrUpdateTags changes only what later launches carry: a new instance gets the replaced
    and added propagating tags, while the instance already running keeps its launch-time tags.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/add-tags.html
    """
    asc = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    marker = [{"Key": "sim2real", "Value": CHECK}]
    subnet = _placement(ctx, ec2)

    template = ctx.unique_name("sim2real-tprop-lt-")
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

    group = ctx.unique_name("sim2real-tprop-asg-")
    asc.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=2, DesiredCapacity=1,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        VPCZoneIdentifier=subnet,
        Tags=[
            {"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True},
            {"Key": "release", "Value": "r1", "PropagateAtLaunch": True},
        ],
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

    def watched(instance_id):
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
        return {t["Key"]: t["Value"] for t in found.get("Tags", []) if t["Key"] in _WATCHED}

    first = _until(ctx, lambda: members()["Instances"],
                   lambda ins: len(ins) == 1 and ins[0]["LifecycleState"] == "InService",
                   "the first instance reaching InService")[0]["InstanceId"]
    _until(ctx, lambda: watched(first), lambda t: t == {"release": "r1"},
           "the first instance carrying its launch-time tag")

    asc.create_or_update_tags(Tags=[
        {"ResourceId": group, "ResourceType": "auto-scaling-group", "Key": "release",
         "Value": "r2", "PropagateAtLaunch": True},
        {"ResourceId": group, "ResourceType": "auto-scaling-group", "Key": "owner-team",
         "Value": "payments", "PropagateAtLaunch": True},
        {"ResourceId": group, "ResourceType": "auto-scaling-group", "Key": "group-only",
         "Value": "kept-on-group", "PropagateAtLaunch": False},
    ])
    on_group = {
        (t["Key"], t["Value"], t["PropagateAtLaunch"])
        for t in members()["Tags"] if t["Key"] in _WATCHED
    }
    assert on_group == {("release", "r2", True), ("owner-team", "payments", True),
                        ("group-only", "kept-on-group", False)}, (
        f"the group's tags after the update read {sorted(on_group)!r}"
    )

    asc.set_desired_capacity(AutoScalingGroupName=group, DesiredCapacity=2)
    pair = _until(ctx, lambda: members()["Instances"],
                  lambda ins: len(ins) == 2 and all(i["LifecycleState"] == "InService" for i in ins),
                  "the second instance reaching InService")
    later = [i["InstanceId"] for i in pair if i["InstanceId"] != first]
    assert len(later) == 1, f"expected one new instance beside the first, got {len(later)}"

    got = _until(ctx, lambda: watched(later[0]), lambda t: "release" in t,
                 "the new instance carrying its launch tags")
    assert got == {"release": "r2", "owner-team": "payments"}, (
        f"the instance launched after the update carries {got!r}"
    )
    kept = watched(first)
    assert kept == {"release": "r1"}, f"the instance already running now carries {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
