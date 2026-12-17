"""update-weights-on-only-some-overrides-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-weights-on-only-some-overrides-rejected"
GROUP = "mixed-instances"
SERVICES = ["autoscaling"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _subnet(ctx, ec2) -> str:
    """A subnet in a tagged VPC of the check's own, both deletes registered as made."""
    vpc = ec2.create_vpc(
        CidrBlock="10.72.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [_TAG]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zone = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}]
    )["AvailabilityZones"][0]["ZoneName"]
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.72.4.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [_TAG]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    return subnet


def _remove_group(asg, name: str) -> None:
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError" and "not found" in str(exc):
            return
        raise
    deadline = time.monotonic() + 240
    while True:
        if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} still described 240 s after its delete")
        time.sleep(2)


def _overrides(asg, name: str) -> list[dict]:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"describing {name} returned {len(groups)} groups"
    policy = groups[0].get("MixedInstancesPolicy")
    assert policy, f"group {name} describes with no MixedInstancesPolicy: {groups[0]!r}"
    return [
        {k: o[k] for k in ("InstanceType", "WeightedCapacity") if k in o}
        for o in policy["LaunchTemplate"]["Overrides"]
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAutoScalingGroup refuses a mixed instances policy that weights only some overrides
    and leaves the group's overrides unchanged; weighting every override is accepted and read back.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-mixed-instances-groups-instance-weighting.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    subnet = _subnet(ctx, ec2)
    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    lt_name = ctx.unique_name("sim2real-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={"ImageId": image},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_TAG]}],
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=lt_name),
                             "InvalidLaunchTemplateName.NotFoundException"))
    spec = {"LaunchTemplateName": lt_name, "Version": "$Latest"}

    def policy(overrides):
        return {
            "LaunchTemplate": {"LaunchTemplateSpecification": spec, "Overrides": overrides},
            "InstancesDistribution": {"OnDemandPercentageAboveBaseCapacity": 100},
        }

    group = ctx.unique_name("sim2real-asg-")
    unweighted = [{"InstanceType": "t3.micro"}, {"InstanceType": "t3.small"}]
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=0, DesiredCapacity=0,
        MixedInstancesPolicy=policy(unweighted), VPCZoneIdentifier=subnet,
        Tags=[{**_TAG, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _remove_group(asg, group))
    assert _overrides(asg, group) == unweighted, (
        f"the created group's overrides are {_overrides(asg, group)!r}, expected {unweighted!r}"
    )

    partial = [{"InstanceType": "t3.micro", "WeightedCapacity": "1"}, {"InstanceType": "t3.small"}]
    got = _refusal(lambda: asg.update_auto_scaling_group(
        AutoScalingGroupName=group, MixedInstancesPolicy=policy(partial)))
    expected = (
        "ValidationError",
        "Not all instance types have a defined WeightedCapacity. "
        "Specify missing weights, or remove all weights, and try again.",
    )
    assert got == expected, f"weighting one of two overrides gave {got!r}, expected {expected!r}"
    after_refusal = _overrides(asg, group)
    assert after_refusal == unweighted, (
        f"the refused update changed the overrides to {after_refusal!r}; expected {unweighted!r}"
    )

    weighted = [
        {"InstanceType": "t3.micro", "WeightedCapacity": "1"},
        {"InstanceType": "t3.small", "WeightedCapacity": "2"},
    ]
    asg.update_auto_scaling_group(AutoScalingGroupName=group, MixedInstancesPolicy=policy(weighted))
    deadline = time.monotonic() + 60
    while True:
        now = _overrides(asg, group)
        if now == weighted or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert now == weighted, f"after weighting every override the group reads {now!r}, expected {weighted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
