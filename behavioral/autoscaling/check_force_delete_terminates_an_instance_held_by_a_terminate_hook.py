"""force-delete-terminates-an-instance-held-by-a-terminate-hook."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "force-delete-terminates-an-instance-held-by-a-terminate-hook"
GROUP = "lifecycle-hooks"
SERVICES = ["autoscaling"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
# The hook would hold the instance this long; the check finishes well inside it.
_HEARTBEAT_S = 3600
# Launching an instance and terminating it each take minutes.
_INSTANCE_WAIT_S = 600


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


def _until(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f} s; last read {value!r}")
        time.sleep(2)


def _subnet_for_type(ctx, ec2) -> str:
    """A subnet in a tagged VPC of the check's own, in a zone offering the instance type."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offered in {sorted(offered)!r}"
    vpc = ec2.create_vpc(
        CidrBlock="10.75.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [_TAG]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.75.6.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [_TAG]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    return subnet


def _members(asg, name: str) -> list[dict]:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    return groups[0]["Instances"] if groups else []


def _ec2_state(ec2, instance_id: str) -> str:
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0][
        "State"]["Name"]


def _force_remove(asg, ec2, name: str) -> None:
    """Force-delete the group if it still exists, then wait until it and its instances are gone."""
    held = [i["InstanceId"] for i in _members(asg, name)]
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if not (exc.response["Error"]["Code"] == "ValidationError" and "not found" in str(exc)):
            raise
    _until(lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
           lambda groups: groups == [], f"group {name} deleted", _INSTANCE_WAIT_S)
    for instance_id in held:
        _until(lambda i=instance_id: _ec2_state(ec2, i), lambda s: s == "terminated",
               "instance terminated", 300)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A ForceDelete of a group whose instance a termination hook holds in Terminating:Wait deletes
    the group and terminates the instance without any CompleteLifecycleAction or heartbeat expiry.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/lifecycle-hooks.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    subnet = _subnet_for_type(ctx, ec2)
    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    lt_name = ctx.unique_name("sim2real-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={"ImageId": image, "InstanceType": _TYPE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_TAG]}],
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=lt_name),
                             "InvalidLaunchTemplateName.NotFoundException"))

    group = ctx.unique_name("sim2real-asg-")
    hook = "hold-on-terminate"
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=1, DesiredCapacity=1,
        LaunchTemplate={"LaunchTemplateName": lt_name, "Version": "$Latest"},
        VPCZoneIdentifier=subnet,
        LifecycleHookSpecificationList=[{
            "LifecycleHookName": hook,
            "LifecycleTransition": "autoscaling:EC2_INSTANCE_TERMINATING",
            "HeartbeatTimeout": _HEARTBEAT_S,
            "DefaultResult": "CONTINUE",
        }],
        Tags=[{**_TAG, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _force_remove(asg, ec2, group))

    up = _until(lambda: _members(asg, group),
                lambda xs: len(xs) == 1 and xs[0]["LifecycleState"] == "InService",
                "one InService instance", _INSTANCE_WAIT_S)
    instance_id = up[0]["InstanceId"]
    assert re.fullmatch(r"i-[0-9a-f]{8}(?:[0-9a-f]{9})?", instance_id), (
        f"the group's instance id {instance_id!r} is not an EC2 instance id"
    )

    asg.set_desired_capacity(AutoScalingGroupName=group, DesiredCapacity=0)
    _until(lambda: [i["LifecycleState"] for i in _members(asg, group)],
           lambda states: states == ["Terminating:Wait"],
           "the instance held in Terminating:Wait", _INSTANCE_WAIT_S)
    assert _ec2_state(ec2, instance_id) == "running", (
        f"the hook-held instance is {_ec2_state(ec2, instance_id)!r} in EC2, expected 'running'"
    )

    asg.delete_auto_scaling_group(AutoScalingGroupName=group, ForceDelete=True)
    _until(lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"],
           lambda groups: groups == [], "the force-deleted group gone", _INSTANCE_WAIT_S)
    final = _until(lambda: _ec2_state(ec2, instance_id), lambda s: s == "terminated",
                   "the hook-held instance terminated", _INSTANCE_WAIT_S)
    assert final == "terminated", f"EC2 reports the instance as {final!r}"

    got = _refusal(lambda: asg.complete_lifecycle_action(
        AutoScalingGroupName=group, LifecycleHookName=hook, InstanceId=instance_id,
        LifecycleActionResult="CONTINUE"))
    expected = ("ValidationError", f"No active Lifecycle Action found with instance ID {instance_id}")
    assert got == expected, f"completing the abandoned action gave {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
