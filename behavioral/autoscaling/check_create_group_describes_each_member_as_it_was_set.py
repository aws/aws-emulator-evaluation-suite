"""create-group-describes-each-member-as-it-was-set."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-group-describes-each-member-as-it-was-set"
GROUP = "group-configuration"
SERVICES = ["autoscaling"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _described(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _release_and_drop(asg, name: str) -> None:
    """Lift the group's deletion protection, delete it, and wait until no describe lists it."""
    if not _described(asg, name):
        return
    asg.update_auto_scaling_group(AutoScalingGroupName=name, DeletionProtection="none")
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    stop = time.monotonic() + 45
    while True:
        if not _described(asg, name):
            return
        if time.monotonic() > stop:
            raise AssertionError(f"group {name} still listed 45 s after its delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The sizes, cooldown, health check, termination, protection, lifetime, warmup, maintenance, zone
    and tag members a launch-template group is created with read back from DescribeAutoScalingGroups
    and DescribeTags as given, and the group's zones are those of the subnets it was placed in.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_CreateAutoScalingGroup.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    image_id = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]

    net = ctx.network()
    zones = net.availability_zones[:2]
    assert len(zones) == 2, f"the run's network offers {len(zones)} zones, two are needed"
    subnets = {net.subnets[z] for z in zones}

    template = ctx.unique_name("sim2real-asg-members-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": image_id, "InstanceType": "t3.micro"},
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_launch_template(LaunchTemplateName=template),
            "InvalidLaunchTemplateName.NotFoundException",
        )
    )

    name = ctx.unique_name("sim2real-asg-members-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=0,
        MaxSize=3,
        DesiredCapacity=0,
        DefaultCooldown=240,
        HealthCheckType="EC2",
        HealthCheckGracePeriod=90,
        VPCZoneIdentifier=",".join(sorted(subnets)),
        TerminationPolicies=["OldestInstance", "Default"],
        NewInstancesProtectedFromScaleIn=True,
        CapacityRebalance=True,
        DeletionProtection="prevent-force-deletion",
        MaxInstanceLifetime=86400,
        DefaultInstanceWarmup=45,
        InstanceMaintenancePolicy={"MinHealthyPercentage": 90, "MaxHealthyPercentage": 120},
        AvailabilityZoneDistribution={"CapacityDistributionStrategy": "balanced-only"},
        AvailabilityZoneImpairmentPolicy={
            "ZonalShiftEnabled": True,
            "ImpairedZoneHealthCheckBehavior": "IgnoreUnhealthy",
        },
        Tags=[
            {"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True},
            {"Key": "tier", "Value": "batch", "PropagateAtLaunch": False},
        ],
    )
    ctx.on_cleanup(lambda: _release_and_drop(asg, name))

    groups = _described(asg, name)
    assert len(groups) == 1, f"describing the new group's name returned {len(groups)} groups"
    g = groups[0]

    scalars = {
        "MinSize": 0,
        "MaxSize": 3,
        "DesiredCapacity": 0,
        "DefaultCooldown": 240,
        "HealthCheckType": "EC2",
        "HealthCheckGracePeriod": 90,
        "TerminationPolicies": ["OldestInstance", "Default"],
        "NewInstancesProtectedFromScaleIn": True,
        "CapacityRebalance": True,
        "DeletionProtection": "prevent-force-deletion",
        "MaxInstanceLifetime": 86400,
        "DefaultInstanceWarmup": 45,
        "InstanceMaintenancePolicy": {"MinHealthyPercentage": 90, "MaxHealthyPercentage": 120},
        "AvailabilityZoneDistribution": {"CapacityDistributionStrategy": "balanced-only"},
        "AvailabilityZoneImpairmentPolicy": {
            "ZonalShiftEnabled": True,
            "ImpairedZoneHealthCheckBehavior": "IgnoreUnhealthy",
        },
    }
    got = {k: g.get(k) for k in scalars}
    mismatched = {k: (scalars[k], got[k]) for k in scalars if got[k] != scalars[k]}
    assert not mismatched, f"members read back differently (set, described): {mismatched!r}"

    assert g["LaunchTemplate"]["LaunchTemplateName"] == template, (
        f"the group names launch template {g['LaunchTemplate']!r}"
    )
    assert g["LaunchTemplate"]["Version"] == "$Latest", f"template version was {g['LaunchTemplate']!r}"
    placed = set(g["VPCZoneIdentifier"].split(","))
    assert placed == subnets, f"the group sits in {len(placed)} subnets, not the {len(subnets)} it was given"
    assert sorted(g["AvailabilityZones"]) == sorted(zones), (
        f"group zones {sorted(g['AvailabilityZones'])!r} differ from its subnets' zones {sorted(zones)!r}"
    )

    described_tags = {
        (t["Key"], t["Value"], t["PropagateAtLaunch"], t["ResourceId"], t["ResourceType"])
        for t in g["Tags"]
    }
    want_tags = {
        ("sim2real", CHECK, True, name, "auto-scaling-group"),
        ("tier", "batch", False, name, "auto-scaling-group"),
    }
    assert described_tags == want_tags, f"group tags read back as {sorted(described_tags)!r}"

    # DescribeTags is a second read of the same tags, scoped to this group.
    tag_rows = {
        (t["Key"], t["Value"], t["PropagateAtLaunch"])
        for p in asg.get_paginator("describe_tags").paginate(
            Filters=[{"Name": "auto-scaling-group", "Values": [name]}]
        )
        for t in p["Tags"]
    }
    assert tag_rows == {("sim2real", CHECK, True), ("tier", "batch", False)}, (
        f"DescribeTags answered {sorted(tag_rows)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
