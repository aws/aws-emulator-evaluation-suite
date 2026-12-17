"""maintenance-policy-max-healthy-outside-100-to-200-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maintenance-policy-max-healthy-outside-100-to-200-rejected"
GROUP = "instance-maintenance-policy"
SERVICES = ["autoscaling", "ec2"]

_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_NET = "10.142.0.0/16"
_SUBNET = "10.142.8.0/24"


def _shaped(value, prefix):
    """Assert ``value`` is an EC2 id of the form ``<prefix>-`` and 8 or 17 hex digits."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value), (
        f"expected a {prefix}- id, got {value!r}")


def _guard(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an accepted request fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, expected a refusal: {out!r}")


def _groups_named(asg, name):
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _policy_of(asg, name):
    found = _groups_named(asg, name)
    assert len(found) == 1, f"expected one group named for the check, describe returned {len(found)}"
    return found[0].get("InstanceMaintenancePolicy")


def _remove_group(asg, name):
    """Delete the empty group, if it was created, and wait until it no longer describes."""
    if not _groups_named(asg, name):
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    deadline = time.monotonic() + 300
    while _groups_named(asg, name):
        if time.monotonic() > deadline:
            raise AssertionError(f"group still described 300 s after its delete: {name!r}")
        time.sleep(2)


_ON_CREATE = "MaxHealthyPercentage must be between 100 and 200 (inclusive)."
_ON_UPDATE = ("MaxHealthyPercentage must be either equal to -1 or between 100 and 200 (inclusive). "
              "A value of -1 is used to remove a previously set value.")
_PAST_MODEL_MAX = ("1 validation error detected: Value '201' at 'instanceMaintenancePolicy."
                   "maxHealthyPercentage' failed to satisfy constraint: Member must have value "
                   "less than or equal to 200")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An instance maintenance policy's MaxHealthyPercentage holds only 100 to 200: 99 and 201 are
    refused on create and update with nothing stored, while 100 and 200 are kept as sent.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-instance-maintenance-policy.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-imp-")
    marker = [{"Key": "sim2real", "Value": name}]

    vpc_id = ec2.create_vpc(
        CidrBlock=_NET, TagSpecifications=[{"ResourceType": "vpc", "Tags": marker}]
    )["Vpc"]["VpcId"]
    _shaped(vpc_id, "vpc")
    ctx.on_cleanup(_guard(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    zone = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}]
    )["AvailabilityZones"][0]["ZoneName"]
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET, AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": marker}],
    )["Subnet"]["SubnetId"]
    _shaped(subnet_id, "subnet")
    ctx.on_cleanup(_guard(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                          "InvalidSubnetID.NotFound"))
    image = ssm.get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": marker}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    _shaped(lt_id, "lt")
    ctx.on_cleanup(_guard(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                          "InvalidLaunchTemplateId.NotFound"))

    def create(policy):
        return asg.create_auto_scaling_group(
            AutoScalingGroupName=name, MinSize=0, MaxSize=1, DesiredCapacity=0,
            LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Default"},
            VPCZoneIdentifier=subnet_id, InstanceMaintenancePolicy=policy,
            Tags=[{"Key": "sim2real", "Value": name, "PropagateAtLaunch": True}],
        )

    ctx.on_cleanup(lambda: _remove_group(asg, name))
    got = _refusal(lambda: create({"MinHealthyPercentage": 0, "MaxHealthyPercentage": 99}))
    assert got == ("ValidationError", _ON_CREATE), (
        f"create with MaxHealthyPercentage 99: got {got!r}")
    assert _groups_named(asg, name) == [], "a refused create left a group behind"

    got = _refusal(lambda: create({"MinHealthyPercentage": 100, "MaxHealthyPercentage": 201}))
    assert got == ("ValidationError", _PAST_MODEL_MAX), (
        f"create with MaxHealthyPercentage 201: got {got!r}")
    assert _groups_named(asg, name) == [], "a refused create left a group behind"

    create({"MinHealthyPercentage": 0, "MaxHealthyPercentage": 100})
    want = {"MinHealthyPercentage": 0, "MaxHealthyPercentage": 100}
    assert _policy_of(asg, name) == want, f"stored policy {_policy_of(asg, name)!r}, sent {want!r}"

    got = _refusal(lambda: asg.update_auto_scaling_group(
        AutoScalingGroupName=name,
        InstanceMaintenancePolicy={"MinHealthyPercentage": 0, "MaxHealthyPercentage": 99}))
    assert got == ("ValidationError", _ON_UPDATE), (
        f"update with MaxHealthyPercentage 99: got {got!r}")
    kept = _policy_of(asg, name)
    assert kept == want, f"a refused update changed the policy to {kept!r}"

    top = {"MinHealthyPercentage": 100, "MaxHealthyPercentage": 200}
    asg.update_auto_scaling_group(AutoScalingGroupName=name, InstanceMaintenancePolicy=top)
    assert _policy_of(asg, name) == top, f"stored policy {_policy_of(asg, name)!r}, sent {top!r}"

    got = _refusal(lambda: asg.update_auto_scaling_group(
        AutoScalingGroupName=name,
        InstanceMaintenancePolicy={"MinHealthyPercentage": 100, "MaxHealthyPercentage": 201}))
    assert got == ("ValidationError", _PAST_MODEL_MAX), (
        f"update with MaxHealthyPercentage 201: got {got!r}")
    kept = _policy_of(asg, name)
    assert kept == top, f"a refused update changed the policy to {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
