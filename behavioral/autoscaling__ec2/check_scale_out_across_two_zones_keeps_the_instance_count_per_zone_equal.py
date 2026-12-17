"""scale-out-across-two-zones-keeps-the-instance-count-per-zone-equal."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scale-out-across-two-zones-keeps-the-instance-count-per-zone-equal"
GROUP = "zone-balance"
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


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A group spanning two zones launches its instances evenly across them, at its first launch
    and again when it scales out, as the zones of the EC2 instances themselves show.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-availability-zone-balanced.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-azbal-")

    subnets = _network(ctx, ec2, name, 2)
    zone_of = {s["SubnetId"]: s["AvailabilityZone"]
               for s in ec2.describe_subnets(SubnetIds=subnets)["Subnets"]}
    assert len(set(zone_of.values())) == 2, f"subnets do not span two zones: {zone_of!r}"
    lt = _template(ctx, ec2, ssm, name)
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=4, DesiredCapacity=2,
        LaunchTemplate={"LaunchTemplateId": lt, "Version": "$Latest"},
        VPCZoneIdentifier=",".join(subnets), HealthCheckGracePeriod=0,
        Tags=[{"Key": "sim2real", "Value": name, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _remove_group(ctx, asg, ec2, name))

    def in_service(count):
        def probe():
            g = _members(asg, name)
            live = [i for i in g["Instances"] if i["LifecycleState"] == "InService"]
            return live if len(live) == count and len(g["Instances"]) == count else None
        return probe

    def per_zone(members):
        ids = [m["InstanceId"] for m in members]
        res = ec2.describe_instances(InstanceIds=ids)["Reservations"]
        seen = {i["InstanceId"]: i for r in res for i in r["Instances"]}
        assert sorted(seen) == sorted(ids), f"EC2 described {len(seen)} of {len(ids)} members"
        counts = {z: 0 for z in sorted(zone_of.values())}
        for iid, inst in seen.items():
            assert inst["SubnetId"] in zone_of, "a member launched outside the group's subnets"
            assert inst["Placement"]["AvailabilityZone"] == zone_of[inst["SubnetId"]], (
                "a member's zone differs from its subnet's zone")
            counts[inst["Placement"]["AvailabilityZone"]] += 1
        asg_zones = sorted(m["AvailabilityZone"] for m in members)
        ec2_zones = sorted(seen[i]["Placement"]["AvailabilityZone"] for i in ids)
        assert asg_zones == ec2_zones, (
            f"Auto Scaling reports zones {asg_zones!r} but EC2 places members in {ec2_zones!r}")
        return sorted(counts.values())

    first = _until(ctx, in_service(2), "two InService instances", cap_s=900.0, every_s=5.0)
    got = per_zone(first)
    assert got == [1, 1], f"two instances over two zones landed as {got!r} per zone"

    asg.set_desired_capacity(AutoScalingGroupName=name, DesiredCapacity=4)
    grown = _until(ctx, in_service(4), "four InService instances", cap_s=900.0, every_s=5.0)
    kept = {m["InstanceId"] for m in first} <= {m["InstanceId"] for m in grown}
    assert kept, "scaling out replaced the instances that were already in service"
    got = per_zone(grown)
    assert got == [2, 2], f"four instances over two zones landed as {got!r} per zone"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
