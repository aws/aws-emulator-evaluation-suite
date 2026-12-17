"""stopping-an-in-service-instance-gets-it-terminated-and-replaced."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stopping-an-in-service-instance-gets-it-terminated-and-replaced"
GROUP = "health-checks"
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
    """An InService instance stopped through EC2 fails the group's EC2 health check: Auto Scaling
    terminates that instance and launches a new one, keeping desired capacity at 1.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-health-checks.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-stop-methods.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-hcstop-")

    subnet = _network(ctx, ec2, name, 1)[0]
    lt = _template(ctx, ec2, ssm, name)
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=1, MaxSize=1, DesiredCapacity=1,
        LaunchTemplate={"LaunchTemplateId": lt, "Version": "$Latest"},
        VPCZoneIdentifier=subnet, HealthCheckGracePeriod=0,
        Tags=[{"Key": "sim2real", "Value": name, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _remove_group(ctx, asg, ec2, name))

    group = _until(ctx, lambda: (lambda g: g if [
        i for i in g["Instances"] if i["LifecycleState"] == "InService"] else None)(
        _members(asg, name)), "one InService instance")
    assert group["HealthCheckType"] == "EC2", (
        f"a group created without a health check type reports {group['HealthCheckType']!r}")
    first = group["Instances"][0]["InstanceId"]
    assert first.startswith("i-"), f"group member id has the wrong shape: {first!r}"
    _until(ctx, lambda: _ec2_state(ec2, first)["State"]["Name"] == "running",
           "EC2 to report the member running")

    stop = ec2.stop_instances(InstanceIds=[first])["StoppingInstances"]
    assert [s["InstanceId"] for s in stop] == [first], f"StopInstances answered for {stop!r}"

    def replaced():
        g = _members(asg, name)
        fresh = [i["InstanceId"] for i in g["Instances"]
                 if i["InstanceId"] != first and i["LifecycleState"] == "InService"]
        return (g, fresh[0]) if fresh else None

    g, second = _until(ctx, replaced, "an InService replacement for the stopped member",
                       cap_s=1200.0, every_s=5.0)
    assert second.startswith("i-"), f"replacement id has the wrong shape: {second!r}"
    assert g["DesiredCapacity"] == 1, f"desired capacity moved to {g['DesiredCapacity']!r}"

    gone = _until(ctx, lambda: (lambda d: d if d["State"]["Name"] == "terminated" else None)(
        _ec2_state(ec2, first)), "EC2 to report the stopped member terminated",
        cap_s=900.0, every_s=5.0)
    assert gone["State"]["Name"] == "terminated", f"stopped member ended {gone['State']!r}"

    _until(ctx, lambda: _ec2_state(ec2, second)["State"]["Name"] == "running",
           "EC2 to report the replacement running")
    fresh = _ec2_state(ec2, second)
    tags_seen = {t["Key"]: t["Value"] for t in fresh.get("Tags", [])}
    assert tags_seen.get("aws:autoscaling:groupName") == name, (
        f"the replacement is not tagged into the group: {tags_seen.get('aws:autoscaling:groupName')!r}")
    assert fresh["SubnetId"] == subnet, "the replacement did not launch into the group's subnet"

    def settled():
        rows = [(i["InstanceId"], i["LifecycleState"]) for i in _members(asg, name)["Instances"]]
        return rows if rows == [(second, "InService")] else None

    _until(ctx, settled, "the group to hold only the replacement", cap_s=600.0, every_s=5.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
