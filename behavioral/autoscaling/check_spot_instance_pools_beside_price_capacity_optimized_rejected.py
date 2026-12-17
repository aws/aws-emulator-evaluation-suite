"""spot-instance-pools-beside-price-capacity-optimized-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "spot-instance-pools-beside-price-capacity-optimized-rejected"
GROUP = "validation"
SERVICES = ["autoscaling"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LABEL = [{"Key": "sim2real", "Value": CHECK}]


def _swallow_missing(undo, *gone_codes: str):
    """Cleanup that runs ``undo``; only the resource's own not-found codes count as already gone."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _zone_offering(ctx, ec2, types: list[str]) -> str:
    """An available zone of the Region that offers every instance type in ``types``."""
    offered = None
    for itype in types:
        found = {
            o["Location"]
            for o in ec2.describe_instance_type_offerings(
                LocationType="availability-zone",
                Filters=[{"Name": "instance-type", "Values": [itype]}],
            )["InstanceTypeOfferings"]
        }
        offered = found if offered is None else offered & found
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone in {ctx.region} offers all of {types!r}"
    return zones[0]


def _network(ctx, ec2, types: list[str]) -> str:
    """A VPC and one subnet owned by this check; returns the subnet id."""
    vpc_id = ec2.create_vpc(
        CidrBlock="10.91.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _LABEL}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_swallow_missing(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.91.4.0/24",
        AvailabilityZone=_zone_offering(ctx, ec2, types),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _LABEL}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _swallow_missing(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )
    return subnet_id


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SpotInstancePools applies only to lowest-price, so a group asking for it beside
    price-capacity-optimized is refused and not created; the same request without it is stored.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_InstancesDistribution.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    types = ["t3.micro", "t3.small"]

    subnet_id = _network(ctx, ec2, types)
    image_id = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    template_name = ctx.unique_name("sim2real-spotlt-")
    template_id = ec2.create_launch_template(
        LaunchTemplateName=template_name,
        LaunchTemplateData={"ImageId": image_id, "InstanceType": types[0]},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _LABEL}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(
        _swallow_missing(
            lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
            "InvalidLaunchTemplateId.NotFound",
        )
    )

    group = ctx.unique_name("sim2real-spotasg-")

    def create(distribution: dict) -> dict:
        return asg.create_auto_scaling_group(
            AutoScalingGroupName=group,
            MinSize=0,
            MaxSize=1,
            DesiredCapacity=0,
            VPCZoneIdentifier=subnet_id,
            MixedInstancesPolicy={
                "LaunchTemplate": {
                    "LaunchTemplateSpecification": {"LaunchTemplateId": template_id},
                    "Overrides": [{"InstanceType": t} for t in types],
                },
                "InstancesDistribution": distribution,
            },
            Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
        )

    # Registered before the refused call: a target that wrongly accepts it still gets cleaned up.
    ctx.on_cleanup(lambda: _remove_group(asg, group))

    spot_only = {"OnDemandBaseCapacity": 0, "OnDemandPercentageAboveBaseCapacity": 0}
    refused = _refusal(
        lambda: create(
            {**spot_only, "SpotAllocationStrategy": "price-capacity-optimized", "SpotInstancePools": 2}
        )
    )
    assert refused == (
        "ValidationError",
        "SpotInstancePools option is only available with the lowest-price allocation strategy.",
    ), (
        f"SpotInstancePools beside price-capacity-optimized answered {refused!r}"
    )
    assert _groups_named(asg, group) == [], "the refused request left a group behind"

    create({**spot_only, "SpotAllocationStrategy": "price-capacity-optimized"})
    described = _groups_named(asg, group)
    assert len(described) == 1, f"the accepted group describes as {len(described)} groups"
    stored = described[0]["MixedInstancesPolicy"]["InstancesDistribution"]
    assert stored["SpotAllocationStrategy"] == "price-capacity-optimized", (
        f"the group stored SpotAllocationStrategy {stored.get('SpotAllocationStrategy')!r}"
    )
    assert "SpotInstancePools" not in stored, (
        f"price-capacity-optimized was stored with SpotInstancePools {stored.get('SpotInstancePools')!r}"
    )
    assert stored["OnDemandPercentageAboveBaseCapacity"] == 0, (
        f"the group stored OnDemandPercentageAboveBaseCapacity "
        f"{stored.get('OnDemandPercentageAboveBaseCapacity')!r}, expected 0"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
