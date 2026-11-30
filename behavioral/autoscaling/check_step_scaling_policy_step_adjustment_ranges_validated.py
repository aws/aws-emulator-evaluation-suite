"""step-scaling-policy-step-adjustment-ranges-validated."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "step-scaling-policy-step-adjustment-ranges-validated"
GROUP = "scaling-policy"
SERVICES = ['autoscaling', 'ec2']

_OVERLAP = ("ValidationError", "StepAdjustment intervals cannot overlap.")
_GAP = ("ValidationError", "StepAdjustment intervals cannot have gaps between them.")
_BOTH_NULL = (
    "ValidationError",
    "Both lower and upper bounds of a StepAdjustment cannot be left unspecified.",
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Step adjustments whose ranges overlap, leave a gap, or have both bounds null are refused, and
    the same policy with contiguous ranges is accepted.
    """
    zones = _zones(ctx, 2)
    vpc = _vpc(ctx, "10.91.0.0/16")
    sub_a = _subnet(ctx, vpc, "10.91.1.0/24", zones[0])
    sub_b = _subnet(ctx, vpc, "10.91.2.0/24", zones[1])
    asg = ctx.client("autoscaling")
    lt = _launch_template(ctx, {"ImageId": _AL2023, "InstanceType": "t3.micro"})
    name = _create_asg(ctx, AutoScalingGroupName=ctx.unique_name("sim2real-asgbb-"), MinSize=0,
                       MaxSize=2, LaunchTemplate={"LaunchTemplateId": lt["id"]},
                       VPCZoneIdentifier=f"{sub_a},{sub_b}")
    bad = {
        "overlap": ([{"MetricIntervalLowerBound": 0.0, "MetricIntervalUpperBound": 20.0, "ScalingAdjustment": 1},
                     {"MetricIntervalLowerBound": 10.0, "ScalingAdjustment": 2}], _OVERLAP),
        "gap": ([{"MetricIntervalLowerBound": 0.0, "MetricIntervalUpperBound": 10.0, "ScalingAdjustment": 1},
                 {"MetricIntervalLowerBound": 20.0, "ScalingAdjustment": 2}], _GAP),
        "both-null": ([{"ScalingAdjustment": 1}], _BOTH_NULL),
    }
    for label, (steps, expected) in bad.items():
        expect_error(lambda steps=steps, label=label: asg.put_scaling_policy(
            AutoScalingGroupName=name, PolicyName=f"steps-{label}", PolicyType="StepScaling",
            AdjustmentType="ChangeInCapacity", StepAdjustments=steps), *expected)
    listed = [p["PolicyName"] for p in asg.describe_policies(AutoScalingGroupName=name)["ScalingPolicies"]]
    assert listed == [], f"refused step policies are listed: {listed!r}"
    asg.put_scaling_policy(
        AutoScalingGroupName=name, PolicyName="steps-contiguous", PolicyType="StepScaling",
        AdjustmentType="ChangeInCapacity",
        StepAdjustments=[{"MetricIntervalLowerBound": 0.0, "MetricIntervalUpperBound": 10.0, "ScalingAdjustment": 1},
                         {"MetricIntervalLowerBound": 10.0, "ScalingAdjustment": 2}])
    listed = [p["PolicyName"] for p in asg.describe_policies(AutoScalingGroupName=name)["ScalingPolicies"]]
    assert listed == ["steps-contiguous"], f"the contiguous step policy lists as {listed!r}"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def expect_error(fn, code, message) -> None:
    got_code, got_message = _error(fn)
    assert got_code == code, f"expected {code}, got {got_code}: {got_message!r}"
    assert got_message == message, f"expected message {message!r}, got {got_message!r}"


def _tags(ctx) -> list[dict]:
    return [{"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-asgbb-")}]


def _spec(ctx, rtype: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": _tags(ctx)}]


_ALREADY_GONE = {"InvalidGroup.NotFound", "InvalidSubnetID.NotFound", "InvalidVpcID.NotFound",
                 "InvalidLaunchTemplateName.NotFoundException", "InvalidLaunchTemplateId.NotFound",
                 "InvalidPlacementGroup.Unknown", "TargetGroupNotFound", "LoadBalancerNotFound"}


def _quiet(fn) -> None:
    """Run one teardown step; only the resource's own not-found codes mean it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _ALREADY_GONE:
            raise


def _zones(ctx, count: int) -> list[str]:
    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}],
    )["AvailabilityZones"]
    names = sorted(z["ZoneName"] for z in zones)
    assert len(names) >= count, f"the region offers {len(names)} zones, {count} are needed"
    return names[:count]


def _vpc(ctx, cidr: str) -> str:
    """A tagged VPC whose delete is registered before anything placed in it."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_spec(ctx, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_vpc(VpcId=vpc)))
    return vpc


def _subnet(ctx, vpc: str, cidr: str, az: str) -> str:
    ec2 = ctx.client("ec2")
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_spec(ctx, "subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_subnet(SubnetId=sub)))
    return sub


_AL2023 = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LIVE_STATES = ["pending", "running", "stopping", "stopped", "shutting-down"]


def _launch_template(ctx, data: dict) -> dict:
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-asgbb-lt-")
    lt = ec2.create_launch_template(LaunchTemplateName=name, LaunchTemplateData=data,
                                    TagSpecifications=_spec(ctx, "launch-template"))["LaunchTemplate"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_launch_template(LaunchTemplateName=name)))
    return {"name": name, "id": lt["LaunchTemplateId"]}


def _asg_gone(ctx, name: str) -> bool:
    asg = ctx.client("autoscaling")
    if asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        return False
    live = ctx.client("ec2").describe_instances(Filters=[
        {"Name": "tag:aws:autoscaling:groupName", "Values": [name]},
        {"Name": "instance-state-name", "Values": _LIVE_STATES}])["Reservations"]
    return not live


def _delete_asg(ctx, name: str) -> None:
    """ForceDelete, then wait until neither Auto Scaling nor EC2 sees anything of the group."""
    try:
        ctx.client("autoscaling").delete_auto_scaling_group(AutoScalingGroupName=name,
                                                            ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError" or \
                "not found" not in exc.response["Error"].get("Message", ""):
            raise
        return
    _poll(lambda: _asg_gone(ctx, name), bool, timeout_s=600.0, interval_s=10.0,
          description=f"group {name} and its instances gone")


def _create_asg(ctx, **kwargs) -> str:
    """CreateAutoScalingGroup with its delete registered first."""
    name = kwargs["AutoScalingGroupName"]
    ctx.on_cleanup(lambda: _delete_asg(ctx, name))
    ctx.client("autoscaling").create_auto_scaling_group(**kwargs)
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
