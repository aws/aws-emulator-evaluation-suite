"""resource-tag-grant-on-a-scaling-plan-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-tag-grant-on-a-scaling-plan-denied"
GROUP = "permissions"
SERVICES = ["autoscaling-plans", "iam"]

_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_DIMENSION = "autoscaling:autoScalingGroup:DesiredCapacity"


_POLICY = "scaling-plan-access"
# A new access key, and a new user policy, are refused for a short while after creation.
_KEY_LAG = frozenset({"InvalidClientTokenId", "UnrecognizedClientException",
                      "InvalidSignatureException"})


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
    label = ctx.unique_name("sim2real-xsvc-aspt-")
    tagspec = [{"Key": "sim2real", "Value": label}]
    vpc = ec2.create_vpc(CidrBlock="10.85.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tagspec}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.85.4.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": tagspec}]
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    template = ctx.unique_name("sim2real-xsvc-aspt-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": image, "InstanceType": _TYPE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tagspec}])
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=template),
                             "InvalidLaunchTemplateName.NotFoundException"))
    group = ctx.unique_name("sim2real-xsvc-aspt-asg-")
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


def _caller(ctx, iam, statements):
    """An IAM user holding only ``statements`` inline: its name, ARN and signing credentials."""
    user = ctx.unique_name("sim2real-xsvc-aspt-")
    arn = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    iam.put_user_policy(UserName=user, PolicyName=_POLICY, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=user, PolicyName=_POLICY), "NoSuchEntity"))
    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_access_key(UserName=user, AccessKeyId=key_id), "NoSuchEntity"))
    return user, arn, {"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]}


def _once_usable(call, lag=_KEY_LAG | {"AccessDeniedException"}):
    """``call()`` once the new key and its policy are honoured, backing off from 1 s."""
    delay = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in lag or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _refusal(fn):
    """(code, message) of the error ``fn`` raises, retrying while a new key is not yet honoured
    on every endpoint; an unexpected success raises."""
    delay = 1.0
    for attempt in range(10):
        try:
            result = fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in _KEY_LAG or attempt == 9:
                return code, exc.response["Error"]["Message"]
        else:
            raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A scaling plan carries no tags, so a DescribeScalingPlans grant on aws:ResourceTag is denied
    even when the plan's group has the tag; the same grant without the condition reads the plan."""
    iam = ctx.client("iam")
    asp = ctx.client("autoscaling-plans")
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    group, label = _group(ctx, ec2, asg, ssm)
    plan = ctx.unique_name("sim2real-xsvc-aspt-plan-")
    ctx.on_cleanup(lambda: _drop_plan(asp, plan))
    asp.create_scaling_plan(
        ScalingPlanName=plan,
        ApplicationSource={"TagFilters": [{"Key": "sim2real", "Values": [label]}]},
        ScalingInstructions=[_instruction(group, 50.0)])
    state = _settled(ctx, asp, plan)
    assert state["StatusCode"] == "Active", (
        f"the plan should reach Active, got {state['StatusCode']!r}: "
        f"{state.get('StatusMessage')!r}")
    group_tags = {t["Key"]: t["Value"] for t in asg.describe_tags(Filters=[
        {"Name": "auto-scaling-group", "Values": [group]}])["Tags"]}
    assert group_tags.get("sim2real") == label, (
        f"the plan's group should carry the tag the grant names, has {sorted(group_tags)!r}")

    def grant(action, **condition):
        statement = {"Effect": "Allow", "Action": f"autoscaling-plans:{action}",
                     "Resource": "*"}
        if condition:
            statement["Condition"] = {"StringEquals": condition}
        return statement

    on_tag = {"aws:ResourceTag/sim2real": label}
    listing = grant("DescribeScalingPlanResources")
    user, arn, creds = _caller(ctx, iam, [listing, grant("DescribeScalingPlans", **on_tag)])
    as_user = ctx.client("autoscaling-plans", creds=creds)
    # The unconditioned statement proves the caller's key and policy are live before any denial.
    held = _once_usable(lambda: as_user.describe_scaling_plan_resources(
        ScalingPlanName=plan, ScalingPlanVersion=1))["ScalingPlanResources"]
    assert [r["ResourceId"] for r in held] == [f"autoScalingGroup/{group}"], (
        f"the caller's unconditioned read lists {len(held)} resource(s), expected the group")

    full = "autoscaling-plans:DescribeScalingPlans"
    denied = ("AccessDeniedException", f"User: {arn} is not authorized to perform: {full} "
              f"because no identity-based policy allows the {full} action")
    read = {"ScalingPlanNames": [plan]}
    got = _refusal(lambda: as_user.describe_scaling_plans(**read))
    assert got == denied, f"a DescribeScalingPlans grant on aws:ResourceTag answered {got!r}"

    iam.put_user_policy(UserName=user, PolicyName=_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [listing, grant("DescribeScalingPlans")]}))
    now = _once_usable(lambda: as_user.describe_scaling_plans(**read))["ScalingPlans"]
    assert [(p["ScalingPlanName"], p["StatusCode"]) for p in now] == [(plan, "Active")], (
        f"without the tag condition the same read lists {len(now)} plan(s), expected it Active")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
