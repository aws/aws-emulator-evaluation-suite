"""warm-pool-on-a-group-whose-template-requests-spot-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "warm-pool-on-a-group-whose-template-requests-spot-rejected"
GROUP = "warm-pool"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_REFUSAL = (
    "You can't add a warm pool to an Auto Scaling group that requests Spot Instances or uses a "
    "mixed instances policy with Spot allocation or instance weights. Warm pools support mixed "
    "instances policies only when they are configured for On-Demand Instances without instance "
    "weights."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {result!r}")


def _tags(kind: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]


def _delete_group(asg, name: str) -> None:
    """Force-delete the group and any warm pool, then wait until the group no longer lists."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
        if asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
            raise
    deadline = time.monotonic() + 300
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} still listed 300 s after its force delete")
        time.sleep(2)


def _template(ctx, ec2, ami: str, extra: dict) -> str:
    name = ctx.unique_name("sim2real-xsvc-wpsp-")
    data = {"ImageId": ami, "InstanceType": _TYPE, **extra}
    ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData=data, TagSpecifications=_tags("launch-template")
    )
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateName=name),
        "InvalidLaunchTemplateName.NotFoundException",
    ))
    return name


def _group(ctx, asg, template: str, subnet_id: str) -> str:
    # MaxSize 0 keeps every group and its warm pool empty: nothing is launched.
    name = ctx.unique_name("sim2real-xsvc-wpsp-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=0, MaxSize=0, DesiredCapacity=0,
        VPCZoneIdentifier=subnet_id,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(asg, name))
    return name


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutWarmPool is refused with ValidationError for a group whose EC2 launch template requests
    Spot, leaves it without a pool, and succeeds once the group moves to an On-Demand template.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-warm-pools.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]

    vpc_id = ec2.create_vpc(CidrBlock="10.42.0.0/16", TagSpecifications=_tags("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.42.1.0/24", TagSpecifications=_tags("subnet")
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
        f"CreateSubnet returned SubnetId {subnet_id!r}"
    )

    on_demand = _template(ctx, ec2, ami, {})
    spot = _template(ctx, ec2, ami, {"InstanceMarketOptions": {"MarketType": "spot"}})
    market = ec2.describe_launch_template_versions(
        LaunchTemplateName=spot, Versions=["$Latest"]
    )["LaunchTemplateVersions"][0]["LaunchTemplateData"].get("InstanceMarketOptions", {})
    assert market.get("MarketType") == "spot", f"the Spot template reads back {market!r}"

    control = _group(ctx, asg, on_demand, subnet_id)
    subject = _group(ctx, asg, spot, subnet_id)

    asg.put_warm_pool(AutoScalingGroupName=control, MinSize=0, PoolState="Stopped")
    held = asg.describe_warm_pool(AutoScalingGroupName=control).get("WarmPoolConfiguration", {})
    assert (held.get("MinSize"), held.get("PoolState")) == (0, "Stopped"), (
        f"the On-Demand group's warm pool reads back {held!r}"
    )

    got = _refusal(lambda: asg.put_warm_pool(
        AutoScalingGroupName=subject, MinSize=0, PoolState="Stopped"))
    assert got == ("ValidationError", _REFUSAL), f"PutWarmPool on the Spot group answered {got!r}"
    absent = asg.describe_warm_pool(AutoScalingGroupName=subject)
    assert "WarmPoolConfiguration" not in absent, (
        f"the refused group holds a warm pool anyway: {absent.get('WarmPoolConfiguration')!r}"
    )

    asg.update_auto_scaling_group(
        AutoScalingGroupName=subject,
        LaunchTemplate={"LaunchTemplateName": on_demand, "Version": "$Latest"},
    )
    asg.put_warm_pool(AutoScalingGroupName=subject, MinSize=0, PoolState="Stopped")
    restored = asg.describe_warm_pool(AutoScalingGroupName=subject).get("WarmPoolConfiguration", {})
    assert (restored.get("MinSize"), restored.get("PoolState")) == (0, "Stopped"), (
        f"after moving to the On-Demand template the group's warm pool reads back {restored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
