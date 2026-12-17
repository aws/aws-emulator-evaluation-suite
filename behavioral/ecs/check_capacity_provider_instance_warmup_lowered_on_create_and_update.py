"""capacity-provider-instance-warmup-lowered-on-create-and-update."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "capacity-provider-instance-warmup-lowered-on-create-and-update"
GROUP = "capacity-providers"
SERVICES = ["ecs"]

_AMI_PARAM = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
_DEFAULT_WARMUP_S = 300


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float = 180.0, step_s: float = 2.0):
    """Poll ``read()`` until ``done(value)``; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(step_s)


def _network(ctx, ec2, label: str) -> str:
    """A VPC with one subnet in an available zone, both deleted at the end; returns the subnet id."""
    def tag_spec(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK},
                                                {"Key": "Name", "Value": label}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=tag_spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reported no available zone"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.61.1.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=tag_spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    return subnet_id


def _empty_group(ctx, autoscaling, template_id: str, subnet_id: str, name: str) -> str:
    """An Auto Scaling group held at zero instances; returns its ARN."""
    autoscaling.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
        MinSize=0, MaxSize=0, DesiredCapacity=0, VPCZoneIdentifier=subnet_id,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )

    def _delete_group() -> None:
        try:
            autoscaling.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError":
                raise
        _wait_for(lambda: autoscaling.describe_auto_scaling_groups(
            AutoScalingGroupNames=[name])["AutoScalingGroups"], lambda g: not g,
            f"Auto Scaling group {name} gone", budget_s=300.0, step_s=2.0)

    ctx.on_cleanup(_delete_group)
    groups = autoscaling.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"the new Auto Scaling group was not readable: {groups!r}"
    return groups[0]["AutoScalingGroupARN"]


def _provider(ecs, name: str) -> dict:
    found = ecs.describe_capacity_providers(capacityProviders=[name])["capacityProviders"]
    assert len(found) == 1, f"DescribeCapacityProviders for {name} returned {len(found)} entries"
    return found[0]


def _create_provider(ctx, ecs, name: str, group_arn: str, scaling: dict) -> None:
    ecs.create_capacity_provider(
        name=name,
        autoScalingGroupProvider={"autoScalingGroupArn": group_arn, "managedScaling": scaling,
                                  "managedTerminationProtection": "DISABLED"},
        tags=[{"key": "sim2real", "value": CHECK}],
    )

    def _delete_provider() -> None:
        try:
            ecs.delete_capacity_provider(capacityProvider=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClientException" or _provider(ecs, name)["status"] != "INACTIVE":
                raise
        _wait_for(lambda: ecs.describe_capacity_providers(capacityProviders=[name])["capacityProviders"],
                  lambda found: all(p["status"] == "INACTIVE" for p in found),
                  f"capacity provider {name} INACTIVE", budget_s=300.0)

    ctx.on_cleanup(_delete_provider)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A capacity provider keeps an instanceWarmupPeriod set below the 300 s default on create and
    lowers it further on update, while a sibling that omits it reads back the 300 s default.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/capacity-cluster-speed-up-ec2.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    autoscaling = ctx.client("autoscaling")
    ssm = ctx.client("ssm")

    subnet_id = _network(ctx, ec2, ctx.unique_name("sim2real-ecswarm-net-"))
    image_id = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    template_name = ctx.unique_name("sim2real-ecswarm-lt-")
    template_id = ec2.create_launch_template(
        LaunchTemplateName=template_name,
        LaunchTemplateData={"ImageId": image_id, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                             "InvalidLaunchTemplateId.NotFound"))

    lowered_group = _empty_group(ctx, autoscaling, template_id, subnet_id,
                                 ctx.unique_name("sim2real-ecswarm-low-"))
    default_group = _empty_group(ctx, autoscaling, template_id, subnet_id,
                                 ctx.unique_name("sim2real-ecswarm-def-"))

    lowered = ctx.unique_name("sim2real-ecswarm-cplow-")
    _create_provider(ctx, ecs, lowered, lowered_group,
                     {"status": "ENABLED", "targetCapacity": 100, "instanceWarmupPeriod": 45})
    defaulted = ctx.unique_name("sim2real-ecswarm-cpdef-")
    _create_provider(ctx, ecs, defaulted, default_group, {"status": "ENABLED", "targetCapacity": 100})

    low = _provider(ecs, lowered)
    assert low["status"] == "ACTIVE", f"the provider with a lowered warm-up is {low['status']!r}, not ACTIVE"
    got = low["autoScalingGroupProvider"]["managedScaling"].get("instanceWarmupPeriod")
    assert got == 45, f"a provider created with instanceWarmupPeriod 45 reads back {got!r}"

    dflt = _provider(ecs, defaulted)
    got = dflt["autoScalingGroupProvider"]["managedScaling"].get("instanceWarmupPeriod")
    assert got == _DEFAULT_WARMUP_S, (
        f"a provider created without instanceWarmupPeriod reads back {got!r}, not the {_DEFAULT_WARMUP_S} s default"
    )

    ecs.update_capacity_provider(
        name=lowered,
        autoScalingGroupProvider={"managedScaling": {"status": "ENABLED", "targetCapacity": 100,
                                                     "instanceWarmupPeriod": 0}},
    )
    after = _wait_for(lambda: _provider(ecs, lowered), lambda p: p.get("updateStatus") == "UPDATE_COMPLETE",
                      "capacity provider update UPDATE_COMPLETE")
    got = after["autoScalingGroupProvider"]["managedScaling"].get("instanceWarmupPeriod")
    assert got == 0, f"after an update to the 0 s minimum the provider reads back {got!r}"
    assert after["autoScalingGroupProvider"]["autoScalingGroupArn"] == lowered_group, (
        "the update that named only managedScaling changed the provider's Auto Scaling group binding"
    )

    sibling = _provider(ecs, defaulted)
    got = sibling["autoScalingGroupProvider"]["managedScaling"].get("instanceWarmupPeriod")
    assert got == _DEFAULT_WARMUP_S, f"updating one provider moved its sibling's warm-up to {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
