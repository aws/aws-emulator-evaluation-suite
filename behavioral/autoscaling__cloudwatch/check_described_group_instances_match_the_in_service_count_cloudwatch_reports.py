"""described-group-instances-match-the-in-service-count-cloudwatch-reports."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "described-group-instances-match-the-in-service-count-cloudwatch-reports"
GROUP = "alerting"
SERVICES = ["autoscaling", "cloudwatch"]

_AMI = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_METRICS = ["GroupInServiceInstances", "GroupTotalInstances"]
_INSTANCE_ID = re.compile(r"^i-[0-9a-f]{8,17}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what: str, timeout_s: float = 300):
    """Read until ``done(value)``; raise naming ``what`` and the last value when time runs out."""
    left = ctx.time_left()
    limit = min(timeout_s, left - 15) if left is not None else timeout_s
    deadline = time.monotonic() + max(limit, 5)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _subnets_offering(ctx, instance_type: str) -> list[str]:
    """The shared network's subnets whose zone offers ``instance_type`` and is available."""
    ec2 = ctx.client("ec2")
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [instance_type]}],
        )["InstanceTypeOfferings"]
    }
    available = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    subnets = ctx.network().subnets
    usable = [subnets[z] for z in sorted(subnets) if z in offered and z in available]
    assert usable, f"no zone of the network offers {instance_type!r}: offered {sorted(offered)!r}"
    return usable


def _launch_template(ctx) -> str:
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-xsvc-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={
            "ImageId": _AMI,
            "InstanceType": _TYPE,
            "TagSpecifications": [
                {"ResourceType": "instance", "Tags": [{"Key": "sim2real", "Value": CHECK}]},
                {"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": CHECK}]},
            ],
        },
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateName=name),
        "InvalidLaunchTemplateName.NotFoundException",
    ))
    return name


def _groups_named(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _delete_group(ctx, asg, name: str) -> None:
    """Force-delete the group, which terminates its instances, and wait until it is gone."""
    if not _groups_named(asg, name):
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_for(ctx, lambda: _groups_named(asg, name), lambda g: not g,
              f"group {name} and its instances to be deleted", timeout_s=900)


def _latest(cloudwatch, group: str, metric: str):
    """The most recent one-minute Maximum of a group metric, or None before any arrives."""
    now = datetime.datetime.now(datetime.timezone.utc)
    points = cloudwatch.get_metric_statistics(
        Namespace="AWS/AutoScaling",
        MetricName=metric,
        Dimensions=[{"Name": "AutoScalingGroupName", "Value": group}],
        StartTime=now - datetime.timedelta(minutes=15),
        EndTime=now + datetime.timedelta(minutes=1),
        Period=60,
        Statistics=["Maximum"],
    )["Datapoints"]
    if not points:
        return None
    return max(points, key=lambda p: p["Timestamp"])["Maximum"]


@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:metrics",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """DescribeAutoScalingGroups lists each launched instance with its InstanceId and an InService
    LifecycleState, and the group metrics CloudWatch receives follow that count from 1 down to 0.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-metrics.html
    """
    asg = ctx.client("autoscaling")
    cloudwatch = ctx.client("cloudwatch")

    subnets = _subnets_offering(ctx, _TYPE)
    template = _launch_template(ctx)
    group = ctx.unique_name("sim2real-xsvc-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=0,
        MaxSize=1,
        DesiredCapacity=1,
        VPCZoneIdentifier=",".join(subnets),
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(ctx, asg, group))
    asg.enable_metrics_collection(
        AutoScalingGroupName=group, Metrics=_METRICS, Granularity="1Minute"
    )

    listed = _wait_for(
        ctx,
        lambda: _groups_named(asg, group)[0]["Instances"],
        lambda rows: len(rows) == 1 and rows[0]["LifecycleState"] == "InService",
        "the group to list one InService instance",
        timeout_s=900,
    )
    row = listed[0]
    instance_id = row["InstanceId"]
    assert _INSTANCE_ID.fullmatch(instance_id), (
        f"the listed InstanceId does not have the EC2 instance id shape ({len(instance_id)} chars)"
    )
    assert row["LaunchTemplate"]["LaunchTemplateName"] == template, (
        f"the listed instance names launch template {row['LaunchTemplate']!r}"
    )
    assert row["InstanceType"] == _TYPE, f"the listed instance type is {row['InstanceType']!r}"

    by_id = asg.describe_auto_scaling_instances(InstanceIds=[instance_id])["AutoScalingInstances"]
    assert [(i["AutoScalingGroupName"], i["LifecycleState"]) for i in by_id] == [
        (group, "InService")
    ], f"DescribeAutoScalingInstances answered {[(i['LifecycleState']) for i in by_id]!r}"

    enabled = sorted(m["Metric"] for m in _groups_named(asg, group)[0]["EnabledMetrics"])
    assert enabled == sorted(_METRICS), f"the group reports enabled metrics {enabled!r}"

    in_service = sum(1 for r in listed if r["LifecycleState"] == "InService")
    reported = _wait_for(
        ctx,
        lambda: {m: _latest(cloudwatch, group, m) for m in _METRICS},
        lambda got: all(got[m] == float(in_service) for m in _METRICS),
        f"CloudWatch's latest group metrics to report {in_service} instance(s)",
        timeout_s=900,
    )
    assert reported == {m: float(in_service) for m in _METRICS}, (
        f"CloudWatch reports {reported!r} for a group listing {in_service} InService instance"
    )

    asg.update_auto_scaling_group(AutoScalingGroupName=group, MinSize=0, DesiredCapacity=0)
    _wait_for(ctx, lambda: _groups_named(asg, group)[0]["Instances"], lambda rows: rows == [],
              "the group to list no instance after scaling to 0", timeout_s=900)
    gone = asg.describe_auto_scaling_instances(InstanceIds=[instance_id])["AutoScalingInstances"]
    assert gone == [], "the terminated instance is still described as a group member"

    emptied = _wait_for(
        ctx,
        lambda: {m: _latest(cloudwatch, group, m) for m in _METRICS},
        lambda got: all(got[m] == 0.0 for m in _METRICS),
        "CloudWatch's latest group metrics to report 0 instances after the scale-in",
        timeout_s=900,
    )
    assert emptied == {m: 0.0 for m in _METRICS}, (
        f"CloudWatch reports {emptied!r} for a group that lists no instance"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
