"""asp-predictive-settings-enums-refused-beside-forecast-only-plan."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asp-predictive-settings-enums-refused-beside-forecast-only-plan"
GROUP = "predictive-scaling-settings"
SERVICES = ["autoscaling-plans"]

_DIM = "autoscaling:autoScalingGroup:DesiredCapacity"
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_MODES = ("ForecastOnly", "ForecastAndScale")
_BEHAVIORS = ("SetMaxCapacityToForecastCapacity", "SetForecastCapacityToMaxCapacity",
              "SetMaxCapacityAboveForecastCapacity")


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
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _enum_message(value: str, member: str, allowed: tuple) -> str:
    """The one-error enum refusal for ``value`` at ``member``, listing ``allowed`` as AWS does."""
    return (f"1 validation error detected: Value '{value}' at '{member}' failed to satisfy "
            f"constraint: Member must satisfy enum value set: [{', '.join(allowed)}]")


def _plans(asp, name: str) -> list:
    return asp.describe_scaling_plans(ScalingPlanNames=[name])["ScalingPlans"]


def _delete_plan(asp, name: str) -> None:
    """Delete version 1 of the plan, waiting out a create still in flight, then wait it gone."""
    for attempt in range(10):
        try:
            asp.delete_scaling_plan(ScalingPlanName=name, ScalingPlanVersion=1)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ObjectNotFoundException":
                return
            if code != "ConcurrentUpdateException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    deadline = time.monotonic() + 240
    while _plans(asp, name):
        if time.monotonic() > deadline:
            raise AssertionError(f"scaling plan {name!r} still listed 240s after its delete")
        time.sleep(2)


def _delete_group(asg, name: str) -> None:
    """Force-delete the group and wait until it no longer describes, so its subnet can go."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if not (err["Code"] == "ValidationError" and "not found" in err.get("Message", "")):
            raise
    deadline = time.monotonic() + 240
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"auto scaling group {name!r} still described 240s after delete")
        time.sleep(2)


def _await_settled(asp, name: str) -> dict:
    """Poll until the plan reports a status other than CreationInProgress, and return it."""
    left = None
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        found = _plans(asp, name)
        if found and found[0]["StatusCode"] != "CreationInProgress":
            return found[0]
        left = found
        time.sleep(2)
    raise AssertionError(f"scaling plan {name!r} never settled; last read {left!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PredictiveScalingMode and PredictiveScalingMaxCapacityBehavior take closed sets: an
    outside value is a ValidationException and stores no plan, while ForecastOnly with
    SetMaxCapacityToForecastCapacity creates a plan that turns Active and reads both back."""
    asp = ctx.client("autoscaling-plans")
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    image = ssm.get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {_TYPE!r}; offerings were {sorted(offered)!r}"

    label = ctx.unique_name("sim2real-behav-aspp-")
    net_tags = [{"Key": "sim2real", "Value": label}, {"Key": "Name", "Value": label}]
    vpc = ec2.create_vpc(CidrBlock="10.83.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": net_tags}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.83.4.0/24", AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": net_tags}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))

    template = ctx.unique_name("sim2real-behav-aspp-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": image, "InstanceType": _TYPE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": net_tags}])
    ctx.on_cleanup(_teardown(lambda t=template: ec2.delete_launch_template(LaunchTemplateName=t),
                             "InvalidLaunchTemplateName.NotFoundException"))

    group = ctx.unique_name("sim2real-behav-aspp-asg-")
    ctx.on_cleanup(lambda g=group: _delete_group(asg, g))
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=0, MaxSize=1, DesiredCapacity=0, VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": label, "PropagateAtLaunch": False}])

    plan = ctx.unique_name("sim2real-behav-aspp-plan-")
    ctx.on_cleanup(lambda p=plan: _delete_plan(asp, p))

    def create(mode: str, behavior: str):
        return asp.create_scaling_plan(
            ScalingPlanName=plan,
            ApplicationSource={"TagFilters": [{"Key": "sim2real", "Values": [label]}]},
            ScalingInstructions=[{
                "ServiceNamespace": "autoscaling",
                "ResourceId": f"autoScalingGroup/{group}",
                "ScalableDimension": _DIM,
                "MinCapacity": 0,
                "MaxCapacity": 1,
                "TargetTrackingConfigurations": [{
                    "PredefinedScalingMetricSpecification": {
                        "PredefinedScalingMetricType": "ASGAverageCPUUtilization"},
                    "TargetValue": 55.0}],
                "PredefinedLoadMetricSpecification": {
                    "PredefinedLoadMetricType": "ASGTotalCPUUtilization"},
                "PredictiveScalingMode": mode,
                "PredictiveScalingMaxCapacityBehavior": behavior,
                "DisableDynamicScaling": True,
            }])

    code, msg = _refusal(lambda: create("Forecast", "SetMaxCapacityToForecastCapacity"))
    assert code == "ValidationException", f"an unknown predictive mode gave {code!r}: {msg!r}"
    want = _enum_message("Forecast", "scalingInstructions.1.member.predictiveScalingMode", _MODES)
    assert msg == want, f"expected the message {want!r}, got {msg!r}"
    assert _plans(asp, plan) == [], "a refused predictive mode still stored a plan"

    code, msg = _refusal(lambda: create("ForecastOnly", "SetMaxCapacityToMaxCapacity"))
    assert code == "ValidationException", f"an unknown max-capacity behavior gave {code!r}: {msg!r}"
    want = _enum_message("SetMaxCapacityToMaxCapacity",
                         "scalingInstructions.1.member.predictiveScalingMaxCapacityBehavior",
                         _BEHAVIORS)
    assert msg == want, f"expected the message {want!r}, got {msg!r}"
    assert _plans(asp, plan) == [], "a refused max-capacity behavior still stored a plan"

    created = create("ForecastOnly", "SetMaxCapacityToForecastCapacity")
    assert created["ScalingPlanVersion"] == 1, f"first version was {created['ScalingPlanVersion']!r}"
    settled = _await_settled(asp, plan)
    assert settled["StatusCode"] == "Active", (
        f"the plan settled as {settled['StatusCode']!r}: {settled.get('StatusMessage')!r}")
    got = settled["ScalingInstructions"][0]
    assert got.get("PredictiveScalingMode") == "ForecastOnly", (
        f"PredictiveScalingMode read back as {got.get('PredictiveScalingMode')!r}")
    assert got.get("PredictiveScalingMaxCapacityBehavior") == "SetMaxCapacityToForecastCapacity", (
        f"PredictiveScalingMaxCapacityBehavior read back as "
        f"{got.get('PredictiveScalingMaxCapacityBehavior')!r}")
    live = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
    assert [g["DesiredCapacity"] for g in live] == [0], (
        f"a forecast-only plan changed the group's desired capacity: {live!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
