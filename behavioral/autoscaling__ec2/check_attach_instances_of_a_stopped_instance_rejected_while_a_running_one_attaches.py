"""attach-instances-of-a-stopped-instance-rejected-while-a-running-one-attaches."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attach-instances-of-a-stopped-instance-rejected-while-a-running-one-attaches"
GROUP = "attach"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"
_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LIVE = ["pending", "running"]
_NOT_GONE = ["pending", "running", "shutting-down", "stopping", "stopped"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AttachInstances refuses an EC2 instance that is stopped and leaves it outside the group,
    while a running neighbour attaches and carries the group tag; once started, it attaches too.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-detach-attach-instances.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    name = ctx.unique_name("sim2real-xsvc-attachstop-")

    subnet = _private_subnet(ctx, ec2, name, "10.74.0.0/16", "10.74.1.0/24")
    template = _template(ctx, ec2, name)
    resp = ec2.run_instances(MinCount=2, MaxCount=2, SubnetId=subnet,
                             LaunchTemplate={"LaunchTemplateId": template, "Version": "$Latest"})
    launched = sorted(i["InstanceId"] for i in resp["Instances"])
    ctx.on_cleanup(lambda ids=tuple(launched): _terminate(ctx, ec2, list(ids)))
    assert len(launched) == 2 and all(i.startswith("i-") for i in launched), (
        f"RunInstances answered {launched!r}")
    running, stopped = launched
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=2, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": template, "Version": "$Latest"},
        VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": name, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda n=name: _drop_group(ctx, asg, ec2, n))

    for iid in launched:
        _until(ctx, lambda i=iid: _ec2_state(ec2, i), lambda s: s == "running", f"{iid} running")
    ec2.stop_instances(InstanceIds=[stopped])
    _until(ctx, lambda: _ec2_state(ec2, stopped), lambda s: s == "stopped", "the instance stopped")

    # Break one thing: the instance is stopped.
    got = _refusal(lambda: asg.attach_instances(AutoScalingGroupName=name, InstanceIds=[stopped]))
    assert got == ("ValidationError",
                   f"Instance {stopped} [{{Code: 80,Name: stopped}}] is not in correct state. "
                   "Instance(s) must be in 'running' state."), (
        f"attaching the stopped instance was answered {got!r}")
    assert _members(asg, name) == set(), "the refused attach still added a member"
    assert _group_tag(ec2, stopped) is None, "the refused attach still tagged the instance"

    # The legal neighbour: the running instance attaches and EC2 shows the group's tag on it.
    asg.attach_instances(AutoScalingGroupName=name, InstanceIds=[running])
    _until(ctx, lambda: _in_service(asg, name), lambda s: s == {running}, "the neighbour InService")
    tag = _until(ctx, lambda: _group_tag(ec2, running), lambda t: t is not None,
                 "the group tag on the attached instance")
    assert tag == name, f"the attached instance carries group tag {tag!r}"
    bounds = _bounds(asg, name)
    assert bounds == (0, 2, 1), f"after one attach (Min, Max, Desired) read {bounds!r}"

    # Restore: started, the identical call succeeds.
    ec2.start_instances(InstanceIds=[stopped])
    _until(ctx, lambda: _ec2_state(ec2, stopped), lambda s: s == "running", "the instance restarted")
    asg.attach_instances(AutoScalingGroupName=name, InstanceIds=[stopped])
    served = _until(ctx, lambda: _in_service(asg, name), lambda s: s == set(launched),
                    "both instances InService")
    assert served == set(launched), f"the group serves {sorted(served)!r}"
    tag = _until(ctx, lambda: _group_tag(ec2, stopped), lambda t: t is not None,
                 "the group tag on the restarted instance")
    assert tag == name, f"the restarted instance carries group tag {tag!r}"
    bounds = _bounds(asg, name)
    assert bounds == (0, 2, 2), f"after both attaches (Min, Max, Desired) read {bounds!r}"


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


def _bounds(asg, name: str) -> tuple:
    groups = _groups(asg, name)
    assert len(groups) == 1, f"group {name} described as {len(groups)} groups"
    g = groups[0]
    return g["MinSize"], g["MaxSize"], g["DesiredCapacity"]


def _in_service(asg, name: str) -> set:
    groups = _groups(asg, name)
    assert len(groups) == 1, f"group {name} described as {len(groups)} groups"
    return {i["InstanceId"] for i in groups[0]["Instances"] if i["LifecycleState"] == "InService"}


def _members(asg, name: str) -> set:
    groups = _groups(asg, name)
    assert len(groups) == 1, f"group {name} described as {len(groups)} groups"
    return {i["InstanceId"] for i in groups[0]["Instances"]}


def _group_tag(ec2, instance_id: str):
    """The aws:autoscaling:groupName tag EC2 holds for the instance, or None."""
    resv = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    tags_ = resv[0]["Instances"][0].get("Tags", [])
    return next((t["Value"] for t in tags_ if t["Key"] == "aws:autoscaling:groupName"), None)


def _ec2_members(ec2, name: str, states=_LIVE) -> set:
    """EC2 instances in ``states`` that carry the group's own membership tag."""
    pages = ec2.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "tag:aws:autoscaling:groupName", "Values": [name]},
        {"Name": "instance-state-name", "Values": states}])
    return {i["InstanceId"] for page in pages for r in page["Reservations"] for i in r["Instances"]}


def _ec2_state(ec2, instance_id: str) -> str:
    resv = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    return resv[0]["Instances"][0]["State"]["Name"]


def _terminate(ctx, ec2, ids: list) -> None:
    """Terminate the directly launched instances and wait until EC2 reads them terminated."""
    ec2.terminate_instances(InstanceIds=ids)
    for iid in ids:
        _until(ctx, lambda i=iid: _ec2_state(ec2, i), lambda s: s == "terminated",
               f"{iid} terminated", 600.0)


def _drop_group(ctx, asg, ec2, name: str) -> None:
    """Force-delete the group, then wait until it and its EC2 instances are gone."""
    groups = _groups(asg, name)
    if groups and groups[0].get("Status") != "Delete in progress":
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _until(ctx, lambda: _groups(asg, name), lambda g: g == [], f"group {name} deleted", 900.0)
    _until(ctx, lambda: _ec2_members(ec2, name, _NOT_GONE), lambda s: s == set(),
           f"the instances of {name} terminated", 600.0)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
