"""half-on-demand-percentage-with-no-base-launches-one-spot-and-one-on-demand."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "half-on-demand-percentage-with-no-base-launches-one-spot-and-one-on-demand"
GROUP = "mixed-instances"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"
_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_GONE = ("InvalidVpcID.NotFound", "InvalidSubnetID.NotFound",
         "InvalidLaunchTemplateId.NotFound", "InvalidLaunchTemplateName.NotFoundException")


def _until(read, ok, what: str, limit_s: float, pause_s: float = 2.0):
    """Re-read until ``ok`` holds on the answer; raise naming ``what`` with the last answer."""
    stop = time.monotonic() + limit_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: not reached in {limit_s:.0f}s, last read {seen!r}")
        time.sleep(pause_s)


def _undo(fn):
    """A cleanup step that treats only the resource's own not-found codes as already done."""
    def step() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _GONE:
                raise
    return step


def _marks(kind: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]


def _zones(ec2) -> list[str]:
    """Up to two available zones that offer the instance size."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offered {sorted(offered)!r}"
    return zones[:2]


def _drop_group(ctx, name: str) -> None:
    """Force-delete the group, then wait until neither service still holds any of it."""
    scaling, ec2 = ctx.client("autoscaling"), ctx.client("ec2")
    try:
        scaling.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] != "ValidationError" or "not found" not in err.get("Message", ""):
            raise

    def leftover():
        groups = scaling.describe_auto_scaling_groups(
            AutoScalingGroupNames=[name])["AutoScalingGroups"]
        alive = [i["InstanceId"] for r in ec2.describe_instances(Filters=[
            {"Name": "tag:aws:autoscaling:groupName", "Values": [name]},
            {"Name": "instance-state-name",
             "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]},
        ])["Reservations"] for i in r["Instances"]]
        return len(groups), alive

    _until(leftover, lambda s: s == (0, []), f"group {name} fully removed", 900.0, 10.0)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """OnDemandPercentageAboveBaseCapacity 50 with no base splits a group of two into one
    On-Demand and one Spot instance, and 100 makes both On-Demand, as EC2 reports each lifecycle.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/mixed-instances-groups-set-up-overview.html
    """
    ec2, scaling = ctx.client("ec2"), ctx.client("autoscaling")
    zones = _zones(ec2)

    vpc_id = ec2.create_vpc(CidrBlock="10.73.0.0/16",
                            TagSpecifications=_marks("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id)))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned id {vpc_id!r}"
    subnets = []
    for index, zone in enumerate(zones):
        sid = ec2.create_subnet(VpcId=vpc_id, CidrBlock=f"10.73.{index + 1}.0/24",
                                AvailabilityZone=zone,
                                TagSpecifications=_marks("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(_undo(lambda s=sid: ec2.delete_subnet(SubnetId=s)))
        assert re.fullmatch(r"subnet-[0-9a-f]+", sid), f"CreateSubnet returned id {sid!r}"
        subnets.append(sid)

    lt_name = ctx.unique_name("sim2real-xsvc-odsplit-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={"ImageId": _IMAGE, "InstanceType": _TYPE,
                            "TagSpecifications": [{"ResourceType": "instance", "Tags": [
                                {"Key": "sim2real", "Value": CHECK}]}]},
        TagSpecifications=_marks("launch-template"))["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_launch_template(LaunchTemplateName=lt_name)))
    assert re.fullmatch(r"lt-[0-9a-f]+", lt_id), f"CreateLaunchTemplate returned id {lt_id!r}"

    def start_group(percentage: int) -> str:
        """Create a two-instance mixed group with no On-Demand base at ``percentage``."""
        name = ctx.unique_name("sim2real-xsvc-odsplit-")
        ctx.on_cleanup(lambda: _drop_group(ctx, name))
        scaling.create_auto_scaling_group(
            AutoScalingGroupName=name, MinSize=0, MaxSize=2, DesiredCapacity=2,
            VPCZoneIdentifier=",".join(subnets),
            MixedInstancesPolicy={
                "LaunchTemplate": {
                    "LaunchTemplateSpecification": {"LaunchTemplateId": lt_id,
                                                    "Version": "$Latest"},
                    "Overrides": [{"InstanceType": _TYPE}, {"InstanceType": "t3.small"}]},
                "InstancesDistribution": {"OnDemandPercentageAboveBaseCapacity": percentage,
                                          "SpotAllocationStrategy": "price-capacity-optimized"}},
            Tags=[{"ResourceId": name, "ResourceType": "auto-scaling-group", "Key": "sim2real",
                   "Value": CHECK, "PropagateAtLaunch": True}])
        return name

    def lifecycles_of(name: str, percentage: int) -> list[str]:
        """Wait for the group's two instances, then the lifecycle EC2 reports for each."""
        group = _until(
            lambda: scaling.describe_auto_scaling_groups(
                AutoScalingGroupNames=[name])["AutoScalingGroups"][0],
            lambda g: len(g["Instances"]) == 2
            and all(i["LifecycleState"] == "InService" for i in g["Instances"]),
            f"group {name} holds two InService instances", 600.0, 5.0)
        spread = group["MixedInstancesPolicy"]["InstancesDistribution"]
        read_back = (spread["OnDemandBaseCapacity"], spread["OnDemandPercentageAboveBaseCapacity"])
        assert read_back == (0, percentage), (
            f"the group reads back base and percentage {read_back!r}, expected (0, {percentage})")
        ids = sorted(i["InstanceId"] for i in group["Instances"])
        assert all(re.fullmatch(r"i-[0-9a-f]+", i) for i in ids), (
            f"the group reports instance ids {ids!r}")
        described = [i for r in ec2.describe_instances(InstanceIds=ids)["Reservations"]
                     for i in r["Instances"]]
        assert len(described) == 2, f"EC2 describes {len(described)} of the group's 2 instances"
        return sorted(i.get("InstanceLifecycle", "on-demand") for i in described)

    half = start_group(50)
    full = start_group(100)

    split = lifecycles_of(half, 50)
    assert split == ["on-demand", "spot"], (
        f"at 50 percent EC2 reports the two instances' lifecycles as {split!r}, expected one "
        f"On-Demand and one Spot")
    control = lifecycles_of(full, 100)
    assert control == ["on-demand", "on-demand"], (
        f"at 100 percent EC2 reports the two instances' lifecycles as {control!r}, expected two "
        f"On-Demand")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
