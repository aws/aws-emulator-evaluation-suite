"""exit-standby-activity-reconciles-with-described-activity."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "exit-standby-activity-reconciles-with-described-activity"
GROUP = "standby"
SERVICES = ["autoscaling"]

_AL2023 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_KIND = "t3.micro"


def _cleanup_tolerating(undo, *missing_codes):
    """Run ``undo``; only the resource's own not-found codes count as done, anything else raises."""

    def _go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return _go


def _poll(ctx, read, done, label, cap_s=600.0):
    """Repeat ``read`` until ``done`` holds for its value, within the check's remaining time."""
    left = ctx.time_left()
    stop = time.monotonic() + (cap_s if left is None else max(5.0, min(cap_s, left - 30.0)))
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"timed out waiting for {label}; last saw {seen!r}")
        time.sleep(2)


def _describe(asg, name):
    hits = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    return hits[0] if hits else None


def _lifecycle(asg, name):
    found = _describe(asg, name) or {}
    return {i["InstanceId"]: i["LifecycleState"] for i in found.get("Instances", [])}


def _drop_group(ctx, asg, name):
    """ForceDelete the group, then poll until it is gone so its instance is terminated."""
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _poll(ctx, lambda: _describe(asg, name), lambda g: g is None, f"{name!r} to disappear", 900.0)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ExitStandby returns one activity whose Details name the instance's own subnet and zone,
    and DescribeScalingActivities later shows that same activity Successful at 100 percent.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_ExitStandby.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    net = ctx.network()
    offers = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_KIND]}])["InstanceTypeOfferings"]}
    usable = [z for z in net.availability_zones if z in offers]
    assert usable, f"none of the network's zones {net.availability_zones!r} offers {_KIND}"

    ami = ssm.get_parameter(Name=_AL2023)["Parameter"]["Value"]
    template = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-xsbact-lt-"),
        LaunchTemplateData={"ImageId": ami, "InstanceType": _KIND},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_cleanup_tolerating(
        lambda: ec2.delete_launch_template(LaunchTemplateId=template),
        "InvalidLaunchTemplateId.NotFound"))

    group = ctx.unique_name("sim2real-xsbact-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateId": template, "Version": "1"},
        MinSize=0, MaxSize=1, DesiredCapacity=1,
        VPCZoneIdentifier=net.subnets[usable[0]],
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _drop_group(ctx, asg, group))

    first = _poll(ctx, lambda: _lifecycle(asg, group),
                  lambda s: len(s) == 1 and list(s.values()) == ["InService"],
                  "one InService instance")
    iid = next(iter(first))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"the group lists instance id {iid!r}"
    asg.enter_standby(AutoScalingGroupName=group, InstanceIds=[iid],
                      ShouldDecrementDesiredCapacity=True)
    _poll(ctx, lambda: _lifecycle(asg, group), lambda s: s == {iid: "Standby"}, "Standby")

    placed = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
    answer = asg.exit_standby(AutoScalingGroupName=group, InstanceIds=[iid])["Activities"]
    assert len(answer) == 1, f"ExitStandby of one instance returned {len(answer)} activities"
    act = answer[0]
    assert sorted(act) == sorted([
        "ActivityId", "AutoScalingGroupName", "Cause", "Description", "Details", "Progress",
        "StartTime", "StatusCode",
    ]), f"the returned activity carries fields {sorted(act)!r}"
    assert re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", act["ActivityId"]
    ), f"the activity id reads {act['ActivityId']!r}"
    assert act["AutoScalingGroupName"] == group, (
        f"the activity names group {act['AutoScalingGroupName']!r}"
    )
    assert act["Description"] == f"Moving EC2 instance out of Standby: {iid}", (
        f"the activity is described as {act['Description']!r}"
    )
    stamp, _, rest = act["Cause"].removeprefix("At ").partition(" instance ")
    assert rest == (
        f"{iid} was moved out of standby in response to a user request, "
        "increasing the capacity from 0 to 1."
    ), f"the activity cause reads {act['Cause']!r}"
    cause_at = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    drift = abs((act["StartTime"] - cause_at).total_seconds())
    assert drift <= 60, f"the cause's time {stamp!r} is {drift} s from StartTime {act['StartTime']!r}"
    where = json.loads(act["Details"])
    assert where == {
        "Availability Zone": placed["Placement"]["AvailabilityZone"],
        "Availability Zone ID": placed["Placement"]["AvailabilityZoneId"],
        "Subnet ID": placed["SubnetId"],
    }, f"the activity details {where!r} do not match where EC2 placed the instance"
    assert act["StatusCode"] in ("PreInService", "InProgress", "Successful"), (
        f"ExitStandby started its activity as {act['StatusCode']!r}"
    )

    def _same_activity():
        rows = asg.describe_scaling_activities(
            AutoScalingGroupName=group, ActivityIds=[act["ActivityId"]])["Activities"]
        return rows[0] if len(rows) == 1 else None

    final = _poll(ctx, _same_activity,
                  lambda r: r is not None and r["StatusCode"] == "Successful",
                  "the activity to succeed")
    assert (final["StatusCode"], final["Progress"]) == ("Successful", 100), (
        f"the described activity ended {final['StatusCode']!r} at {final['Progress']!r} percent"
    )
    assert (final["Description"], final["Cause"]) == (act["Description"], act["Cause"]), (
        f"the described activity reads {final['Description']!r} / {final['Cause']!r}"
    )
    state = _lifecycle(asg, group)
    assert state == {iid: "InService"}, f"after the activity the group holds {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
