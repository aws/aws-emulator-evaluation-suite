"""put-warm-pool-while-pool-deletes-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-warm-pool-while-pool-deletes-rejected"
GROUP = "state-machine"
SERVICES = ["autoscaling"]

INSTANCE_TYPE = "t3.micro"
AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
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


def _refused(call):
    """(code, message, HTTP status) of the refused ``call``; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _drop_template(ec2, lt_id):
    try:
        ec2.delete_launch_template(LaunchTemplateId=lt_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
            raise


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutWarmPool on a group whose warm pool is still being force-deleted is refused and leaves the
    deletion running; once the pool is gone the identical request creates a new one.
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    subnet_id, sg_id = _subnet_and_group(ctx, ec2)
    ami = ssm.get_parameter(Name=AMI_PARAMETER)["Parameter"]["Value"]
    label = [{"Key": "sim2real", "Value": CHECK}]

    lt_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-behav-wpdt-"),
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

    name = ctx.unique_name("sim2real-behav-wpdg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"},
        MinSize=0,
        MaxSize=1,
        DesiredCapacity=0,
        VPCZoneIdentifier=subnet_id,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda n=name: _drop_group(ctx, asg, ec2, n))

    def put_pool():
        return asg.put_warm_pool(AutoScalingGroupName=name, MinSize=1, PoolState="Stopped")

    def pool():
        return asg.describe_warm_pool(AutoScalingGroupName=name)

    put_pool()
    _poll(pool, lambda w: len(w["Instances"]) == 1, "one warm instance listed", _seconds(ctx, 300))

    asg.delete_warm_pool(AutoScalingGroupName=name, ForceDelete=True)
    got = _refused(put_pool)
    expected = ("ValidationError", "You cannot update a warm pool while it is deleting.", 400)
    assert got == expected, f"PutWarmPool while the pool deletes: expected {expected!r}, got {got!r}"

    deleting = pool()
    assert deleting["WarmPoolConfiguration"].get("Status") == "PendingDelete", (
        f"the refused PutWarmPool changed the deleting pool: {deleting!r}"
    )

    _poll(pool, lambda w: "WarmPoolConfiguration" not in w, "warm pool deleted", _seconds(ctx, 600))
    put_pool()
    stored = _poll(pool, lambda w: "WarmPoolConfiguration" in w, "new warm pool", _seconds(ctx, 120))
    config = stored["WarmPoolConfiguration"]
    seen = (config.get("MinSize"), config.get("PoolState"), config.get("Status"))
    assert seen == (1, "Stopped", None), f"recreated pool (MinSize, PoolState, Status) is {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
