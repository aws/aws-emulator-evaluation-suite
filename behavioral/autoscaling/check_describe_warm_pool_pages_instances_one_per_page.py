"""describe-warm-pool-pages-instances-one-per-page."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-warm-pool-pages-instances-one-per-page"
GROUP = "pagination"
SERVICES = ["autoscaling"]

INSTANCE_TYPE = "t3.micro"
AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
POOL_SIZE = 2
INSTANCE_ID = re.compile(r"^i-[0-9a-f]{8,17}$")
LT_ID = re.compile(r"^lt-[0-9a-f]{17}$")


def _poll(read, ok, label, budget_s):
    """Re-read until ``ok`` accepts the value; past ``budget_s`` raise with the last value."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last saw {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _seconds(ctx, floor_s):
    return max(floor_s, ctx.time_left() - 60)


def _subnet_and_group(ctx, ec2):
    """A subnet of the run's network in a zone selling the instance type, plus the VPC's group."""
    net = ctx.network()
    selling = {
        row["Location"]
        for row in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    usable = [zone for zone in net.availability_zones if zone in selling]
    assert usable, f"{INSTANCE_TYPE} is offered in none of {net.availability_zones!r}"
    return net.subnets[usable[0]], net.security_group_id


def _drop_group(ctx, asg, ec2, name):
    """ForceDelete the group and wait until the group and all its instances are gone."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if not exc.response["Error"].get("Message", "").startswith("AutoScalingGroup name not found"):
            raise
    limit = _seconds(ctx, 600)
    _poll(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
        lambda groups: groups == [],
        f"deletion of {name}",
        limit,
    )

    def remaining():
        reservations = ec2.describe_instances(
            Filters=[{"Name": "tag:aws:autoscaling:groupName", "Values": [name]}]
        )["Reservations"]
        return [
            inst["InstanceId"]
            for res in reservations
            for inst in res["Instances"]
            if inst["State"]["Name"] != "terminated"
        ]

    _poll(remaining, lambda left: left == [], f"termination of the instances of {name}", limit)


def _drop_template(ec2, lt_id):
    try:
        ec2.delete_launch_template(LaunchTemplateId=lt_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
            raise


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeWarmPool with MaxRecords 1 returns one warm instance and a NextToken, and that token
    returns the other instance and no token: the pages split the pool with no instance twice.
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    subnet_id, sg_id = _subnet_and_group(ctx, ec2)
    ami = ssm.get_parameter(Name=AMI_PARAMETER)["Parameter"]["Value"]
    label = [{"Key": "sim2real", "Value": CHECK}]

    lt_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-behav-wpgt-"),
        LaunchTemplateData={
            "ImageId": ami,
            "InstanceType": INSTANCE_TYPE,
            "NetworkInterfaces": [
                {"DeviceIndex": 0, "AssociatePublicIpAddress": False, "Groups": [sg_id]}
            ],
            "MetadataOptions": {"HttpTokens": "required"},
            "TagSpecifications": [
                {"ResourceType": "instance", "Tags": label},
                {"ResourceType": "volume", "Tags": label},
            ],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": label}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda lt=lt_id: _drop_template(ec2, lt))
    assert LT_ID.match(lt_id), f"launch template id shape is off: {lt_id!r}"

    name = ctx.unique_name("sim2real-behav-wpgp-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"},
        MinSize=0,
        MaxSize=POOL_SIZE,
        DesiredCapacity=0,
        VPCZoneIdentifier=subnet_id,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda n=name: _drop_group(ctx, asg, ec2, n))

    asg.put_warm_pool(AutoScalingGroupName=name, MinSize=POOL_SIZE, PoolState="Stopped")

    whole = _poll(
        lambda: asg.describe_warm_pool(AutoScalingGroupName=name),
        lambda w: len(w["Instances"]) == POOL_SIZE,
        f"{POOL_SIZE} warm instances listed",
        _seconds(ctx, 300),
    )
    assert "NextToken" not in whole, f"an unpaged read of {POOL_SIZE} instances was cut: {whole!r}"
    pool_ids = sorted(i["InstanceId"] for i in whole["Instances"])
    for iid in pool_ids:
        assert INSTANCE_ID.match(iid), f"warm instance id shape is off: {iid!r}"
    assert len(set(pool_ids)) == POOL_SIZE, f"the unpaged read repeats an instance: {pool_ids!r}"

    first = asg.describe_warm_pool(AutoScalingGroupName=name, MaxRecords=1)
    first_ids = [i["InstanceId"] for i in first["Instances"]]
    assert len(first_ids) == 1, f"MaxRecords 1 returned {len(first_ids)} instances: {first_ids!r}"
    token = first.get("NextToken")
    assert isinstance(token, str) and token, f"a full first page carried no NextToken: {first!r}"
    assert first["WarmPoolConfiguration"]["MinSize"] == POOL_SIZE, (
        f"first page pool configuration: {first['WarmPoolConfiguration']!r}"
    )

    second = asg.describe_warm_pool(AutoScalingGroupName=name, MaxRecords=1, NextToken=token)
    second_ids = [i["InstanceId"] for i in second["Instances"]]
    assert len(second_ids) == 1, f"the second page held {len(second_ids)} instances: {second_ids!r}"
    assert "NextToken" not in second, f"the last page still carried a NextToken: {second!r}"
    assert second["WarmPoolConfiguration"]["MinSize"] == POOL_SIZE, (
        f"second page pool configuration: {second['WarmPoolConfiguration']!r}"
    )

    assert set(first_ids).isdisjoint(second_ids), (
        f"an instance appears on both pages: {first_ids!r} and {second_ids!r}"
    )
    assert sorted(first_ids + second_ids) == pool_ids, (
        f"pages {first_ids!r} + {second_ids!r} do not make up the pool {pool_ids!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
