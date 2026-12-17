"""subnet-holding-a-group-instance-delete-rejected-until-force-delete-terminates-it."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subnet-holding-a-group-instance-delete-rejected-until-force-delete-terminates-it"
GROUP = "dependency"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"
_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LIVE = ["pending", "running"]
_NOT_GONE = ["pending", "running", "shutting-down", "stopping", "stopped"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """EC2 refuses to delete a subnet that holds a group's live instance; ForceDelete of the group
    terminates that instance, after which the identical DeleteSubnet succeeds.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/as-process-shutdown.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    name = ctx.unique_name("sim2real-xsvc-subnethold-")

    subnet = _private_subnet(ctx, ec2, name, "10.73.0.0/16", "10.73.1.0/24")
    template = _template(ctx, ec2, name)
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=1, MaxSize=1, DesiredCapacity=1,
        LaunchTemplate={"LaunchTemplateId": template, "Version": "$Latest"},
        VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": name, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda n=name: _drop_group(ctx, asg, ec2, n))

    first = _until(ctx, lambda: _ec2_members(ec2, name), bool, "the group's first EC2 instance")
    assert len(first) == 1, f"a group of desired 1 launched {sorted(first)!r}"
    (member,) = first
    assert member.startswith("i-"), f"EC2 named the member {member!r}"
    _until(ctx, lambda: _in_service(asg, name), lambda s: s == first, "the member InService")

    # Break one thing: the subnet still holds the group's running instance.
    got = _refusal(lambda: ec2.delete_subnet(SubnetId=subnet))
    assert got == ("DependencyViolation",
                   f"The subnet '{subnet}' has dependencies and cannot be deleted."), (
        f"deleting the occupied subnet was answered {got!r}")
    kept = ec2.describe_subnets(SubnetIds=[subnet])["Subnets"]
    assert [s["SubnetId"] for s in kept] == [subnet], f"the refused delete left {kept!r}"
    assert _ec2_state(ec2, member) == "running", "the refused delete stopped the member"

    # Restore: ForceDelete takes the group's capacity to zero and terminates its instance.
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _until(ctx, lambda: _groups(asg, name), lambda g: g == [], "the group to be deleted", 900.0)
    state = _until(ctx, lambda: _ec2_state(ec2, member), lambda s: s == "terminated",
                   "the member to reach terminated")
    assert state == "terminated", f"the group's instance ended {state!r}"
    _until(ctx, lambda: _interfaces(ec2, subnet), lambda e: e == [],
           "the member's interface released", 300.0)

    # The identical call now succeeds, and the subnet reads as gone.
    ec2.delete_subnet(SubnetId=subnet)
    gone = _refusal(lambda: ec2.describe_subnets(SubnetIds=[subnet]))
    assert gone == ("InvalidSubnetID.NotFound", f"The subnet ID '{subnet}' does not exist"), (
        f"reading the deleted subnet was answered {gone!r}")


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup that raises on any failure but the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, done, what: str, budget_s: float = 600.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value at the deadline."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(budget_s, left - 120.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _private_subnet(ctx, ec2, name: str, vpc_cidr: str, cidr: str) -> str:
    """A VPC and one subnet in a zone that offers the instance type, both deleted at the end."""
    tag = [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]
    vpc = ec2.create_vpc(CidrBlock=vpc_cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet: _delete_subnet(ctx, ec2, s),
                             "InvalidSubnetID.NotFound"))
    return subnet


def _delete_subnet(ctx, ec2, subnet: str) -> None:
    """Delete the subnet once no network interface of a terminated instance remains in it."""
    _until(ctx, lambda: ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet]}])["NetworkInterfaces"],
        lambda e: e == [], f"the interfaces in {subnet} released", 300.0)
    ec2.delete_subnet(SubnetId=subnet)


def _template(ctx, ec2, name: str) -> str:
    """A launch template whose instances and volumes carry the sim2real tag."""
    tag = [{"Key": "sim2real", "Value": name}]
    lt = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={
            "ImageId": _IMAGE, "InstanceType": _TYPE,
            "TagSpecifications": [{"ResourceType": "instance", "Tags": tag},
                                  {"ResourceType": "volume", "Tags": tag}],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tag}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda t=lt: ec2.delete_launch_template(LaunchTemplateId=t),
                             "InvalidLaunchTemplateId.NotFound"))
    return lt


def _groups(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _in_service(asg, name: str) -> set:
    groups = _groups(asg, name)
    assert len(groups) == 1, f"group {name} described as {len(groups)} groups"
    return {i["InstanceId"] for i in groups[0]["Instances"] if i["LifecycleState"] == "InService"}


def _ec2_members(ec2, name: str, states=_LIVE) -> set:
    """EC2 instances in ``states`` that carry the group's own membership tag."""
    pages = ec2.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "tag:aws:autoscaling:groupName", "Values": [name]},
        {"Name": "instance-state-name", "Values": states}])
    return {i["InstanceId"] for page in pages for r in page["Reservations"] for i in r["Instances"]}


def _ec2_state(ec2, instance_id: str) -> str:
    resv = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    return resv[0]["Instances"][0]["State"]["Name"]


def _drop_group(ctx, asg, ec2, name: str) -> None:
    """Force-delete the group, then wait until it and its EC2 instances are gone."""
    groups = _groups(asg, name)
    if groups and groups[0].get("Status") != "Delete in progress":
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _until(ctx, lambda: _groups(asg, name), lambda g: g == [], f"group {name} deleted", 900.0)
    _until(ctx, lambda: _ec2_members(ec2, name, _NOT_GONE), lambda s: s == set(),
           f"the instances of {name} terminated", 600.0)


def _interfaces(ec2, subnet: str) -> list:
    return ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet]}])["NetworkInterfaces"]

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
