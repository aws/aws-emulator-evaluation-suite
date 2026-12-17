"""metrics-collection-five-listed-metrics-then-later-enable-merges."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metrics-collection-five-listed-metrics-then-later-enable-merges"
GROUP = "state-machine"
SERVICES = ["autoscaling"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_FIVE = [
    "GroupMinSize",
    "GroupMaxSize",
    "GroupDesiredCapacity",
    "GroupInServiceInstances",
    "GroupTotalInstances",
]
_LATER = "GroupTotalCapacity"


def _swallow_missing(undo, *gone_codes: str):
    """Cleanup that runs ``undo``; only the resource's own not-found codes count as already gone."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _a_zone(ctx, ec2, itype: str) -> str:
    """An available zone of the Region that offers ``itype``."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone in {ctx.region} offers {itype}"
    return zones[0]


def _groups_named(asg, name: str) -> list[dict]:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _remove_group(asg, name: str) -> None:
    """Force-delete the group and wait until a describe no longer returns it."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        message = exc.response["Error"]["Message"]
        if not (exc.response["Error"]["Code"] == "ValidationError" and "not found" in message):
            raise
    deadline = time.monotonic() + 300
    while _groups_named(asg, name):
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} still describes 300 s after its delete")
        time.sleep(2)


def _enabled_becomes(asg, name: str, want: dict[str, str]) -> dict[str, str]:
    """Poll the group's EnabledMetrics (metric -> granularity) until it equals ``want``."""
    deadline = time.monotonic() + 60
    while True:
        groups = _groups_named(asg, name)
        assert len(groups) == 1, f"group {name} describes as {len(groups)} groups"
        seen = {m["Metric"]: m["Granularity"] for m in groups[0]["EnabledMetrics"]}
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"EnabledMetrics settled on {seen!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """EnableMetricsCollection turns on exactly the five listed group metrics at 1Minute, and a
    later enable naming another metric adds it beside them instead of replacing them.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_EnableMetricsCollection.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.93.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _LABEL}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_swallow_missing(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.93.2.0/24",
        AvailabilityZone=_a_zone(ctx, ec2, "t3.micro"),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _LABEL}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _swallow_missing(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )

    image_id = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    template_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-metlt-"),
        LaunchTemplateData={"ImageId": image_id, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _LABEL}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(
        _swallow_missing(
            lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
            "InvalidLaunchTemplateId.NotFound",
        )
    )

    group = ctx.unique_name("sim2real-metasg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        MinSize=0,
        MaxSize=1,
        DesiredCapacity=0,
        VPCZoneIdentifier=subnet_id,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _remove_group(asg, group))
    assert _groups_named(asg, group)[0]["EnabledMetrics"] == [], (
        "a new group already reports enabled metrics"
    )

    catalog = {m["Metric"] for m in asg.describe_metric_collection_types()["Metrics"]}
    assert set(_FIVE) | {_LATER} <= catalog, (
        f"the metric catalog lacks {sorted((set(_FIVE) | {_LATER}) - catalog)!r}"
    )

    asg.enable_metrics_collection(AutoScalingGroupName=group, Granularity="1Minute", Metrics=_FIVE)
    _enabled_becomes(asg, group, {m: "1Minute" for m in _FIVE})

    asg.enable_metrics_collection(
        AutoScalingGroupName=group, Granularity="1Minute", Metrics=[_LATER]
    )
    _enabled_becomes(asg, group, {m: "1Minute" for m in [*_FIVE, _LATER]})

    asg.disable_metrics_collection(AutoScalingGroupName=group)
    _enabled_becomes(asg, group, {})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
