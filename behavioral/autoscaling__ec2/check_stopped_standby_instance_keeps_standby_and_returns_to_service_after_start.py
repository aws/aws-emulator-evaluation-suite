"""stopped-standby-instance-keeps-standby-and-returns-to-service-after-start."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stopped-standby-instance-keeps-standby-and-returns-to-service-after-start"
GROUP = "standby"
SERVICES = ["autoscaling", "ec2"]

_ITYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, probe, what: str, cap_s: float = 900.0, every_s: float = 2.0):
    """Poll ``probe`` until it returns something truthy; raise naming ``what`` on timeout."""
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(cap_s, left - 240.0))
    last = None
    while True:
        last = probe()
        if last:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(every_s)


def _retry_dependency(fn, attempts: int = 10) -> None:
    """Retry a VPC delete while released interfaces still hold it, with backoff."""
    delay = 2.0
    for i in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or i == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _tag_spec(kind: str, name: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                           {"Key": "Name", "Value": name}]}


def _network(ctx, ec2, name: str, count: int) -> list:
    """A VPC with one subnet in each of ``count`` zones that offer the instance type."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_ITYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert len(zones) >= count, f"need {count} zones offering {_ITYPE!r}, found {zones!r}"
    vpc = ec2.create_vpc(CidrBlock="10.83.0.0/16",
                         TagSpecifications=[_tag_spec("vpc", name)])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: _retry_dependency(lambda: ec2.delete_vpc(VpcId=v)),
                             "InvalidVpcID.NotFound"))
    subnets = []
    for n, zone in enumerate(zones[:count], start=1):
        subnet = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.83.{n}.0/24", AvailabilityZone=zone,
            TagSpecifications=[_tag_spec("subnet", name)])["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(
            lambda s=subnet: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=s)),
            "InvalidSubnetID.NotFound"))
        subnets.append(subnet)
    return subnets


def _template(ctx, ec2, ssm, name: str) -> str:
    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    lt = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={
            "ImageId": image, "InstanceType": _ITYPE,
            "TagSpecifications": [_tag_spec("instance", name), _tag_spec("volume", name)],
        },
        TagSpecifications=[_tag_spec("launch-template", name)],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda i=lt: ec2.delete_launch_template(LaunchTemplateId=i),
                             "InvalidLaunchTemplateId.NotFound"))
    return lt


def _remove_group(ctx, asg, ec2, name: str) -> None:
    """ForceDelete the group, then wait until it is gone and its instances are terminated."""
    if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        return
    for i in range(10):
        try:
            asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ScalingActivityInProgress" or i == 9:
                raise
            time.sleep(min(2.0 * 2 ** i, 30.0))
    _until(ctx, lambda: not asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"], f"group {name} to be deleted",
        cap_s=1200.0, every_s=5.0)

    def ended():
        res = ec2.describe_instances(Filters=[
            {"Name": "tag:aws:autoscaling:groupName", "Values": [name]},
            {"Name": "instance-state-name",
             "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]}])
        return not [i for r in res["Reservations"] for i in r["Instances"]]

    _until(ctx, ended, f"the instances of {name} to terminate", cap_s=900.0, every_s=5.0)


def _members(asg, name: str) -> dict:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"describing {name} returned {len(groups)} groups"
    return groups[0]


def _ec2_state(ec2, iid: str) -> dict:
    res = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    return res[0]["Instances"][0]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Standby instance stopped through EC2 reaches stopped while Auto Scaling keeps it in Standby
    and Healthy, and once started it returns to service as the same instance, not a replacement.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-stop-methods.html
    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/as-enter-exit-standby.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-sbstop-")

    subnet = _network(ctx, ec2, name, 1)[0]
    lt = _template(ctx, ec2, ssm, name)
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=1, DesiredCapacity=1,
        LaunchTemplate={"LaunchTemplateId": lt, "Version": "$Latest"},
        VPCZoneIdentifier=subnet, HealthCheckGracePeriod=0,
        Tags=[{"Key": "sim2real", "Value": name, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _remove_group(ctx, asg, ec2, name))

    group = _until(ctx, lambda: (lambda g: g if [
        i for i in g["Instances"] if i["LifecycleState"] == "InService"] else None)(
        _members(asg, name)), "one InService instance")
    iid = group["Instances"][0]["InstanceId"]
    assert iid.startswith("i-"), f"group member id has the wrong shape: {iid!r}"
    _until(ctx, lambda: _ec2_state(ec2, iid)["State"]["Name"] == "running",
           "EC2 to report the member running")

    asg.enter_standby(AutoScalingGroupName=name, InstanceIds=[iid],
                      ShouldDecrementDesiredCapacity=True)
    _until(ctx, lambda: _members(asg, name)["Instances"][0]["LifecycleState"] == "Standby",
           "the member to reach Standby")

    stop = ec2.stop_instances(InstanceIds=[iid])["StoppingInstances"]
    assert [s["InstanceId"] for s in stop] == [iid], f"StopInstances answered for {stop!r}"
    assert stop[0]["CurrentState"]["Name"] in ("stopping", "stopped"), (
        f"StopInstances reported {stop[0]['CurrentState']!r}")
    stopped = _until(ctx, lambda: (lambda d: d if d["State"]["Name"] == "stopped" else None)(
        _ec2_state(ec2, iid)), "EC2 to report the member stopped")
    reason = (stopped["StateReason"]["Code"], stopped["StateReason"]["Message"])
    assert reason == ("Client.UserInitiatedShutdown",
                      "Client.UserInitiatedShutdown: User initiated shutdown"), (
        f"stopped instance carries state reason {reason!r}")

    held = asg.describe_auto_scaling_instances(InstanceIds=[iid])["AutoScalingInstances"]
    got = [(h["InstanceId"], h["AutoScalingGroupName"], h["LifecycleState"], h["HealthStatus"])
           for h in held]
    assert got == [(iid, name, "Standby", "HEALTHY")], (
        f"a stopped Standby instance must stay Standby and HEALTHY in its group: {got!r}")
    g = _members(asg, name)
    assert g["DesiredCapacity"] == 0, f"desired capacity after standby: {g['DesiredCapacity']!r}"
    assert [i["InstanceId"] for i in g["Instances"]] == [iid], (
        f"the group holds {len(g['Instances'])} members, expected only the Standby one")

    ec2.start_instances(InstanceIds=[iid])
    _until(ctx, lambda: _ec2_state(ec2, iid)["State"]["Name"] == "running",
           "EC2 to report the member running again")
    asg.exit_standby(AutoScalingGroupName=name, InstanceIds=[iid])
    back = _until(ctx, lambda: (lambda g: g if [
        i for i in g["Instances"] if i["LifecycleState"] == "InService"] else None)(
        _members(asg, name)), "the member to return to InService")
    rows = [(i["InstanceId"], i["LifecycleState"], i["HealthStatus"]) for i in back["Instances"]]
    assert rows == [(iid, "InService", "Healthy")], (
        f"the started instance must return to service itself, not be replaced: {rows!r}")
    assert back["DesiredCapacity"] == 1, (
        f"ExitStandby must restore desired capacity to 1, got {back['DesiredCapacity']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
