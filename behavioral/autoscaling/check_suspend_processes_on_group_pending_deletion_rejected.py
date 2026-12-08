"""suspend-processes-on-group-pending-deletion-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "suspend-processes-on-group-pending-deletion-rejected"
GROUP = "negative-classes"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"
_PENDING_DELETE = "Processes may not be suspended while the AutoScaling group is pending delete"


def _refusal(fn):
    """(code, message, HTTP status) of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _poll(read, what, budget_s):
    """Re-read until ``read()`` is truthy, backing off from 2 s; raise when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s; last read {got!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _groups(asg, name):
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _suspended(group):
    return sorted(p["ProcessName"] for p in group["SuspendedProcesses"])


def _usable_zone(ec2):
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
    )["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_INSTANCE_TYPE}; offerings were {sorted(offered)!r}"
    return zones[0]


def _group_teardown(ctx, ec2, asg, name, done):
    """Force-delete ``name`` unless already deleting, then wait until it and its instances are gone."""

    def undo():
        groups = _groups(asg, name)
        if groups and groups[0].get("Status") != "Delete in progress":
            asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
        budget = max(120.0, min(900.0, ctx.time_left() - 30.0))
        _poll(lambda: not _groups(asg, name), f"group {name} deleted", budget)

        def instances_ended():
            reservations = ec2.describe_instances(Filters=[
                {"Name": "tag:aws:autoscaling:groupName", "Values": [name]},
                {"Name": "instance-state-name",
                 "Values": ["pending", "running", "shutting-down", "stopping", "stopped"]},
            ])["Reservations"]
            return not any(r["Instances"] for r in reservations)

        _poll(instances_ended, f"instances of {name} terminated", budget)
        done.add(name)

    return undo


def _network_teardown(undo, needs, done, what):
    """Delete a network piece only once every group placed in it is confirmed gone."""

    def run_undo():
        left = sorted(set(needs) - done)
        if left:
            raise AssertionError(f"{what} kept: groups {left!r} not confirmed deleted")
        undo()

    return run_undo


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SuspendProcesses on a group whose deletion is under way is refused with ValidationError and
    stores nothing, while the identical call on a live twin group is accepted and recorded.
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ssm = ctx.client("ssm")
    doomed = ctx.unique_name("sim2real-behav-asg-pdel-")
    twin = ctx.unique_name("sim2real-behav-asg-twin-")
    groups = (doomed, twin)
    done: set = set()

    zone = _usable_zone(ec2)
    vpc_id = ec2.create_vpc(CidrBlock="10.83.0.0/16", TagSpecifications=[{
        "ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": doomed},
                                        {"Key": "Name", "Value": doomed}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_network_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), groups, done,
                                     f"vpc {vpc_id}"))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned id {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.83.1.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "sim2real", "Value": doomed}]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_network_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), groups,
                                     done, f"subnet {subnet_id}"))
    assert subnet_id.startswith("subnet-"), f"CreateSubnet returned id {subnet_id!r}"

    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    template_id = ec2.create_launch_template(
        LaunchTemplateName=doomed,
        LaunchTemplateData={
            "ImageId": image, "InstanceType": _INSTANCE_TYPE,
            "TagSpecifications": [{"ResourceType": "instance",
                                   "Tags": [{"Key": "sim2real", "Value": doomed}]}],
        },
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": doomed}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda t=template_id: ec2.delete_launch_template(LaunchTemplateId=t))
    assert template_id.startswith("lt-"), f"CreateLaunchTemplate returned id {template_id!r}"

    for name, desired in ((doomed, 1), (twin, 0)):
        asg.create_auto_scaling_group(
            AutoScalingGroupName=name, MinSize=0, MaxSize=1, DesiredCapacity=desired,
            LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
            VPCZoneIdentifier=subnet_id,
            Tags=[{"Key": "sim2real", "Value": name, "PropagateAtLaunch": True}],
        )
        ctx.on_cleanup(_group_teardown(ctx, ec2, asg, name, done))

    budget = max(120.0, min(480.0, ctx.time_left() - 300.0))
    _poll(lambda: [i for i in _groups(asg, doomed)[0]["Instances"]
                   if i["LifecycleState"] == "InService"], f"an InService instance in {doomed}", budget)
    _poll(lambda: all(a["StatusCode"] in ("Successful", "Failed", "Cancelled") for a in
                      asg.describe_scaling_activities(AutoScalingGroupName=doomed)["Activities"]),
          f"scaling activities of {doomed} finished", budget)

    asg.suspend_processes(AutoScalingGroupName=doomed, ScalingProcesses=["AZRebalance"])
    live = _suspended(_groups(asg, doomed)[0])
    assert live == ["AZRebalance"], f"live group should hold AZRebalance suspended, read {live!r}"

    asg.delete_auto_scaling_group(AutoScalingGroupName=doomed, ForceDelete=True)
    deleting = [g.get("Status") for g in _groups(asg, doomed)]
    assert deleting == ["Delete in progress"], (
        f"after ForceDelete the group should list once as pending delete, read {deleting!r}")

    got = _refusal(lambda: asg.suspend_processes(
        AutoScalingGroupName=doomed, ScalingProcesses=["AlarmNotification"]))
    assert got == ("ValidationError", _PENDING_DELETE, 400), (
        f"SuspendProcesses on a group pending delete answered {got!r}")

    after = _groups(asg, doomed)
    assert len(after) == 1, f"the deleting group should still list once, read {len(after)} groups"
    assert after[0].get("Status") == "Delete in progress", (
        f"the group should still be pending delete, read status {after[0].get('Status')!r}")
    held = _suspended(after[0])
    assert held == ["AZRebalance"], (
        f"the deleting group should keep only AZRebalance suspended, read {held!r}")

    asg.suspend_processes(AutoScalingGroupName=twin, ScalingProcesses=["AlarmNotification"])
    twin_held = _suspended(_groups(asg, twin)[0])
    assert twin_held == ["AlarmNotification"], (
        f"the live twin should record AlarmNotification suspended, read {twin_held!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
