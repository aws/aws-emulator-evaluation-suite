"""capacity-provider-instance-warmup-above-9999-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "capacity-provider-instance-warmup-above-9999-rejected"
GROUP = "capacity-providers"
SERVICES = ["ecs"]

_AMI_PARAM = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
_MAX_WARMUP_S = 9999
_RANGE_MESSAGE = ("The managed scaling instance warmup period value is invalid. Specify an integer "
                  "greater than or equal to 0 and less than or equal to 9999 and try again.")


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

    vpc_id = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=tag_spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reported no available zone"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.62.1.0/24", AvailabilityZone=zones[0],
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


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateCapacityProvider refuses an instanceWarmupPeriod of 10000 s, one past the 9999 s it
    accepts, and leaves the stored value as it was; 9999 s itself is accepted and read back.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ManagedScaling.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    autoscaling = ctx.client("autoscaling")
    ssm = ctx.client("ssm")

    subnet_id = _network(ctx, ec2, ctx.unique_name("sim2real-ecswmax-net-"))
    image_id = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    template_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-ecswmax-lt-"),
        LaunchTemplateData={"ImageId": image_id, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                             "InvalidLaunchTemplateId.NotFound"))
    group_arn = _empty_group(ctx, autoscaling, template_id, subnet_id,
                             ctx.unique_name("sim2real-ecswmax-asg-"))

    name = ctx.unique_name("sim2real-ecswmax-cp-")
    _create_provider(ctx, ecs, name, group_arn,
                     {"status": "ENABLED", "targetCapacity": 100, "instanceWarmupPeriod": 120})
    before = _provider(ecs, name)["autoScalingGroupProvider"]["managedScaling"].get("instanceWarmupPeriod")
    assert before == 120, f"the provider created with instanceWarmupPeriod 120 reads back {before!r}"

    got = _refusal(lambda: ecs.update_capacity_provider(
        name=name,
        autoScalingGroupProvider={"managedScaling": {"status": "ENABLED", "targetCapacity": 100,
                                                     "instanceWarmupPeriod": _MAX_WARMUP_S + 1}},
    ))
    assert got == ("ClientException", _RANGE_MESSAGE), (
        f"an instanceWarmupPeriod of {_MAX_WARMUP_S + 1} was refused with {got!r}"
    )
    kept = _provider(ecs, name)
    stored = kept["autoScalingGroupProvider"]["managedScaling"].get("instanceWarmupPeriod")
    assert stored == 120, f"the refused update still moved the stored warm-up to {stored!r}"

    ecs.update_capacity_provider(
        name=name,
        autoScalingGroupProvider={"managedScaling": {"status": "ENABLED", "targetCapacity": 100,
                                                     "instanceWarmupPeriod": _MAX_WARMUP_S}},
    )
    after = _wait_for(lambda: _provider(ecs, name), lambda p: p.get("updateStatus") == "UPDATE_COMPLETE",
                      "capacity provider update UPDATE_COMPLETE")
    stored = after["autoScalingGroupProvider"]["managedScaling"].get("instanceWarmupPeriod")
    assert stored == _MAX_WARMUP_S, f"after an update to the {_MAX_WARMUP_S} s maximum the provider reads {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
