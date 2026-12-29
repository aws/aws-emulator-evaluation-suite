"""plan-reusing-an-application-source-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "plan-reusing-an-application-source-rejected"
GROUP = "application-source"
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
    """The plan once it has left CreationInProgress; it may take a few seconds to list at all."""
    last = None
    pause = 2.0
    while (ctx.time_left() or 600.0) > 120:
        last = _plan(asp, name)
        if last and last["StatusCode"] != "CreationInProgress":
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
    label = ctx.unique_name("sim2real-xsvc-aspm-")
    tagspec = [{"Key": "sim2real", "Value": label}]
    vpc = ec2.create_vpc(CidrBlock="10.83.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tagspec}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.83.4.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": tagspec}]
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    template = ctx.unique_name("sim2real-xsvc-aspm-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": image, "InstanceType": _TYPE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tagspec}])
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=template),
                             "InvalidLaunchTemplateName.NotFoundException"))
    group = ctx.unique_name("sim2real-xsvc-aspm-asg-")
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


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _plan_policies(asg, group, plan):
    """The group's target tracking policies a plan named ``plan`` put there."""
    return [p for p in _policies(asg, group)
            if p["PolicyName"].startswith(f"AutoScaling-{plan}-")]


def _await_policies(ctx, asg, group, plan, want):
    """The plan's policies on the group once their count is ``want``."""
    seen = None
    pause = 2.0
    while (ctx.time_left() or 600.0) > 90:
        seen = _plan_policies(asg, group, plan)
        if len(seen) == want:
            return seen
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    raise AssertionError(
        f"the group never carried {want} policy(ies) of plan {plan!r}; last saw {seen!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateScalingPlan refuses a source another plan already uses, and nothing reaches the
    group; once that plan is deleted its policy leaves the group, and the same create succeeds."""
    asp = ctx.client("autoscaling-plans")
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    group, label = _group(ctx, ec2, asg, ssm)
    source = {"TagFilters": [{"Key": "sim2real", "Values": [label]}]}

    holder = ctx.unique_name("sim2real-xsvc-aspm-hold-")
    ctx.on_cleanup(lambda: _drop_plan(asp, holder))
    asp.create_scaling_plan(ScalingPlanName=holder, ApplicationSource=source,
                            ScalingInstructions=[_instruction(group, 60.0)])
    held = _settled(ctx, asp, holder)
    assert held["StatusCode"] == "Active", (
        f"the first plan over the group should reach Active, got {held['StatusCode']!r}: "
        f"{held.get('StatusMessage')!r}")
    applied = _await_policies(ctx, asg, group, holder, 1)[0]
    assert applied["PolicyType"] == "TargetTrackingScaling", (
        f"the plan put a {applied['PolicyType']!r} policy on the group")
    assert applied["TargetTrackingConfiguration"]["TargetValue"] == 60.0, (
        f"the group's policy tracks {applied['TargetTrackingConfiguration']!r}, expected 60")

    latecomer = ctx.unique_name("sim2real-xsvc-aspm-late-")
    ctx.on_cleanup(lambda: _drop_plan(asp, latecomer))
    attempt = {"ScalingPlanName": latecomer, "ApplicationSource": source,
               "ScalingInstructions": [_instruction(group, 30.0)]}
    got = _refusal(lambda: asp.create_scaling_plan(**attempt))
    assert got == ("ValidationException", (
        f"A scaling plan with name {holder} already uses the same application source. "
        "Application source must be unique across scaling plans.")), (
        f"a second plan over the same application source answered {got!r}")
    assert _plan(asp, latecomer) is None, "the refused plan still lists"
    assert _plan_policies(asg, group, latecomer) == [], (
        "the refused plan still put a scaling policy on the group")
    kept = _plan_policies(asg, group, holder)
    assert [p["TargetTrackingConfiguration"]["TargetValue"] for p in kept] == [60.0], (
        f"after the refusal the group carries {kept!r} from the first plan, expected its "
        "one policy at 60")

    _drop_plan(asp, holder)
    _await_policies(ctx, asg, group, holder, 0)

    asp.create_scaling_plan(**attempt)
    late = _settled(ctx, asp, latecomer)
    assert late["StatusCode"] == "Active", (
        f"with the source free again the same create should reach Active, got "
        f"{late['StatusCode']!r}: {late.get('StatusMessage')!r}")
    now = _await_policies(ctx, asg, group, latecomer, 1)[0]
    assert now["TargetTrackingConfiguration"]["TargetValue"] == 30.0, (
        f"the second plan's policy on the group tracks {now['TargetTrackingConfiguration']!r}, "
        "expected 30")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
