"""custom-cpu-target-reaches-the-group-policy."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-cpu-target-reaches-the-group-policy"
GROUP = "scaling-strategy"
SERVICES = ["autoscaling", "autoscaling-plans"]

_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_DIMENSION = "autoscaling:autoScalingGroup:DesiredCapacity"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _plan(asp, name):
    found = asp.describe_scaling_plans(ScalingPlanNames=[name])["ScalingPlans"]
    return found[0] if found else None


def _settled(ctx, asp, name):
    """The plan once no create or update is in progress; a new plan may take seconds to list."""
    last = None
    pause = 2.0
    while (ctx.time_left() or 600.0) > 120:
        last = _plan(asp, name)
        if last and last["StatusCode"] not in ("CreationInProgress", "UpdateInProgress"):
            return last
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    raise AssertionError(f"plan never settled; last read {last!r}")


def _drop_plan(asp, name, version=1, budget_s=300.0):
    """Delete the plan, waiting out a concurrent update, then until it no longer lists."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    for _ in range(10):
        try:
            asp.delete_scaling_plan(ScalingPlanName=name, ScalingPlanVersion=version)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ObjectNotFoundException":
                return
            if code != "ConcurrentUpdateException" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    pause = 2.0
    while _plan(asp, name) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"scaling plan {name!r} still lists after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _drop_group(asg, name, budget_s=300.0):
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
        if asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
            raise
        return
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"Auto Scaling group {name!r} still exists after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _group(ctx, ec2, asg, ssm):
    """A VPC, subnet, launch template and an empty Auto Scaling group, all torn down after."""
    image = ssm.get_parameter(Name=_AMI)["Parameter"]["Value"]
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no zone in {ctx.region} offers {_TYPE}"
    label = ctx.unique_name("sim2real-xsvc-aspa-")
    tagspec = [{"Key": "sim2real", "Value": label}]
    vpc = ec2.create_vpc(CidrBlock="10.84.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tagspec}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.84.4.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": tagspec}]
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    template = ctx.unique_name("sim2real-xsvc-aspa-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": image, "InstanceType": _TYPE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tagspec}])
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=template),
                             "InvalidLaunchTemplateName.NotFoundException"))
    group = ctx.unique_name("sim2real-xsvc-aspa-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=0, MaxSize=1, DesiredCapacity=0, VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": label, "PropagateAtLaunch": True}])
    ctx.on_cleanup(lambda: _drop_group(asg, group), holds_earlier=True)
    return group, label


def _instruction(group, target):
    return {
        "ServiceNamespace": "autoscaling",
        "ResourceId": f"autoScalingGroup/{group}",
        "ScalableDimension": _DIMENSION,
        "MinCapacity": 0,
        "MaxCapacity": 1,
        "TargetTrackingConfigurations": [{
            "PredefinedScalingMetricSpecification": {
                "PredefinedScalingMetricType": "ASGAverageCPUUtilization"},
            "TargetValue": target,
        }],
    }


def _policies(asg, group):
    out = []
    for page in asg.get_paginator("describe_policies").paginate(AutoScalingGroupName=group):
        out.extend(page["ScalingPolicies"])
    return out


def _plan_policies(asg, group, plan):
    """The group's target tracking policies a plan named ``plan`` put there."""
    return [p for p in _policies(asg, group)
            if p["PolicyName"].startswith(f"AutoScaling-{plan}-")]


def _await_targets(ctx, asg, group, plan, want):
    """The plan's policies on the group once their target values are exactly ``want``."""
    seen = None
    pause = 2.0
    while (ctx.time_left() or 600.0) > 90:
        seen = _plan_policies(asg, group, plan)
        if sorted(p["TargetTrackingConfiguration"]["TargetValue"] for p in seen) == want:
            return seen
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    raise AssertionError(
        f"the group's policies from plan {plan!r} never tracked {want}; last saw {seen!r}")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A plan instruction with a custom average-CPU TargetValue of 40 becomes the group's target
    tracking policy at 40; updating the plan to 70 retargets it, and deleting the plan removes it."""
    asp = ctx.client("autoscaling-plans")
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    group, label = _group(ctx, ec2, asg, ssm)
    plan = ctx.unique_name("sim2real-xsvc-aspa-plan-")
    ctx.on_cleanup(lambda: _drop_plan(asp, plan))
    asp.create_scaling_plan(
        ScalingPlanName=plan,
        ApplicationSource={"TagFilters": [{"Key": "sim2real", "Values": [label]}]},
        ScalingInstructions=[_instruction(group, 40.0)])
    state = _settled(ctx, asp, plan)
    assert state["StatusCode"] == "Active", (
        f"the plan should reach Active, got {state['StatusCode']!r}: "
        f"{state.get('StatusMessage')!r}")

    resources = asp.describe_scaling_plan_resources(
        ScalingPlanName=plan, ScalingPlanVersion=1)["ScalingPlanResources"]
    assert [(r["ResourceId"], r["ScalingStatusCode"]) for r in resources] == [
        (f"autoScalingGroup/{group}", "Active")], (
        f"the plan's resources read {resources!r}, expected the one group Active")
    named = [p["PolicyName"] for p in resources[0]["ScalingPolicies"]]

    live = _await_targets(ctx, asg, group, plan, [40.0])[0]
    assert live["PolicyType"] == "TargetTrackingScaling", (
        f"the plan put a {live['PolicyType']!r} policy on the group")
    tracking = live["TargetTrackingConfiguration"]
    assert tracking["PredefinedMetricSpecification"]["PredefinedMetricType"] == (
        "ASGAverageCPUUtilization"), f"the group's policy tracks {tracking!r}"
    assert tracking["DisableScaleIn"] is False, (
        f"the plan's policy must scale in as well as out, got {tracking!r}")
    assert live["Enabled"] is True, f"the plan's policy on the group is disabled: {live!r}"
    assert live["PolicyName"] in named, (
        f"the group's policy is not one the plan reports; plan names {len(named)} policy(ies)")

    asp.update_scaling_plan(ScalingPlanName=plan, ScalingPlanVersion=1,
                            ScalingInstructions=[_instruction(group, 70.0)])
    moved = _await_targets(ctx, asg, group, plan, [70.0])
    assert len(moved) == 1, f"after the update the group carries {moved!r} from the plan"
    state = _settled(ctx, asp, plan)
    assert state["StatusCode"] == "Active", (
        f"the updated plan should settle Active, got {state['StatusCode']!r}: "
        f"{state.get('StatusMessage')!r}")

    _drop_plan(asp, plan)
    _await_targets(ctx, asg, group, plan, [])
    left = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
    assert [g["AutoScalingGroupName"] for g in left] == [group], (
        "deleting the plan must leave the group itself in place")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
