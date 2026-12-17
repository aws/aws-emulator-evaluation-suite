"""termination-protection-refuses-terminate-instances-but-not-scale-in."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "termination-protection-refuses-terminate-instances-but-not-scale-in"
GROUP = "termination"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TAG = {"Key": "sim2real", "Value": CHECK}
_LIVE = ["pending", "running", "stopping", "stopped", "shutting-down"]


def _teardown(undo, *not_found: str):
    """A cleanup that returns only when ``undo`` succeeds or answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, what: str, budget_s: float, every_s: float = 5.0):
    """``read()`` until ``done`` holds for its result; raises quoting the last read on timeout."""
    stop = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f} s, last read {seen!r}")
        time.sleep(every_s)


def _zone(ec2) -> str:
    """The first available zone, by name, that offers the instance type."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    names = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert names, f"no available zone offers {_TYPE!r}"
    return names[0]


def _instances_in(ec2, vpc_id: str) -> list[dict]:
    pages = ec2.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "instance-state-name", "Values": _LIVE}])
    return [i for page in pages for r in page["Reservations"] for i in r["Instances"]]


def _clear_vpc_instances(ec2, vpc_id: str) -> None:
    """Lift termination protection from any instance left in the VPC, terminate it, wait it out."""
    left = _instances_in(ec2, vpc_id)
    for inst in left:
        if inst["State"]["Name"] != "shutting-down":
            ec2.modify_instance_attribute(InstanceId=inst["InstanceId"],
                                          DisableApiTermination={"Value": False})
            _teardown(lambda i=inst["InstanceId"]: ec2.terminate_instances(InstanceIds=[i]),
                      "InvalidInstanceID.NotFound")()
    if left:
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[i["InstanceId"] for i in left],
            WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _delete_group(asc, name: str) -> None:
    """Force-delete the group and wait until Auto Scaling no longer describes it."""
    _teardown(lambda: asc.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True),
              "ValidationError")()
    _poll(lambda: asc.describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"],
        lambda groups: groups == [], f"group {name} deleted", 600)


def _state(ec2, instance_id: str) -> str:
    reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    return reservations[0]["Instances"][0]["State"]["Name"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An instance launched with DisableApiTermination refuses TerminateInstances with
    OperationNotPermitted and keeps running, yet an Auto Scaling scale-in still terminates it.
    """
    ec2 = ctx.client("ec2")
    asc = ctx.client("autoscaling")
    ssm = ctx.client("ssm")

    zone = _zone(ec2)
    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"{_AMI_PARAM} resolved to {ami!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.75.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [_TAG]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.75.0.0/24", AvailabilityZone=zone,
                                  TagSpecifications=[{"ResourceType": "subnet", "Tags": [_TAG]}],
                                  )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))

    lt_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-xsvc-termprot-"),
        LaunchTemplateData={
            "ImageId": ami, "InstanceType": _TYPE, "DisableApiTermination": True,
            "TagSpecifications": [{"ResourceType": "instance", "Tags": [_TAG]},
                                  {"ResourceType": "volume", "Tags": [_TAG]}],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_TAG]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))
    # Runs after the group's delete: no protected instance outlives the check or holds the subnet.
    ctx.on_cleanup(lambda: _clear_vpc_instances(ec2, vpc_id))

    group = ctx.unique_name("sim2real-xsvc-termprot-")
    asc.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=1, DesiredCapacity=1,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "1"}, VPCZoneIdentifier=subnet_id,
        Tags=[{**_TAG, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(asc, group))

    members = _poll(
        lambda: asc.describe_auto_scaling_groups(
            AutoScalingGroupNames=[group])["AutoScalingGroups"][0]["Instances"],
        lambda found: len(found) == 1 and found[0]["LifecycleState"] == "InService",
        "one InService instance", min(600, (ctx.time_left() or 1800.0) / 3))
    instance_id = members[0]["InstanceId"]

    attr = ec2.describe_instance_attribute(InstanceId=instance_id, Attribute="disableApiTermination")
    assert attr["DisableApiTermination"] == {"Value": True}, (
        f"the launched instance reads disableApiTermination {attr['DisableApiTermination']!r}")

    try:
        result = ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        raise AssertionError(f"TerminateInstances on a protected instance returned {result!r}")
    assert code == "OperationNotPermitted", f"TerminateInstances answered code {code!r}"
    assert message == (
        f"The instance '{instance_id}' may not be terminated. Modify its 'disableApiTermination' "
        "instance attribute and try again."), f"TerminateInstances answered message {message!r}"
    state = _state(ec2, instance_id)
    assert state == "running", f"the refused terminate left the instance {state!r}"

    asc.set_desired_capacity(AutoScalingGroupName=group, DesiredCapacity=0, HonorCooldown=False)
    _poll(lambda: _state(ec2, instance_id), lambda s: s == "terminated",
          "scale-in terminating the protected instance", min(600, (ctx.time_left() or 1800.0) / 2))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
