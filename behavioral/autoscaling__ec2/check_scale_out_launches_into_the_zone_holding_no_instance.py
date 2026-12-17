"""scale-out-launches-into-the-zone-holding-no-instance."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scale-out-launches-into-the-zone-holding-no-instance"
GROUP = "zone-balance"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TAG = {"Key": "sim2real", "Value": CHECK}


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


def _until(read, ready, what: str, budget_s: float):
    """Read until ``ready(value)`` holds; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f} s; last read {value!r}")
        time.sleep(2)


def _two_zones(ec2) -> list[str]:
    """Two available zones that offer the instance type, sorted by name."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert len(zones) >= 2, f"two available zones offering {_TYPE!r} are needed, found {zones!r}"
    return zones[:2]


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet, waiting with backoff while a terminated instance's interface detaches."""
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
            time.sleep(min(30, 2 ** attempt))


def _delete_group(asc, ec2, name: str) -> None:
    """Force-delete the group, then wait until it and every instance it launched are gone."""
    ids = [i["InstanceId"] for g in asc.describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"] for i in g["Instances"]]
    _teardown(lambda: asc.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True),
              "ValidationError")()
    _until(lambda: asc.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
           lambda groups: groups == [], f"group {name} deletion", 900)
    if ids:
        _until(lambda: {r["InstanceId"]: r["State"]["Name"]
                        for res in ec2.describe_instances(InstanceIds=ids)["Reservations"]
                        for r in res["Instances"]},
               lambda states: all(s == "terminated" for s in states.values()),
               "instance termination", 600)


def _in_service(asc, name: str) -> dict[str, str]:
    """{instance id: zone} of the group's InService members."""
    groups = asc.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"group {name} describes as {groups!r}"
    return {i["InstanceId"]: i["AvailabilityZone"] for i in groups[0]["Instances"]
            if i["LifecycleState"] == "InService"}


def _ec2_placement(ec2, ids: list[str]) -> dict[str, tuple[str, str]]:
    """{instance id: (zone, subnet id)} as EC2 describes the instances."""
    out: dict[str, tuple[str, str]] = {}
    for page in ec2.get_paginator("describe_instances").paginate(InstanceIds=ids):
        for res in page["Reservations"]:
            for inst in res["Instances"]:
                out[inst["InstanceId"]] = (inst["Placement"]["AvailabilityZone"], inst["SubnetId"])
    return out


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With one instance in one of its two zones, a scale-out launches the next instance in the
    other zone, the one holding the fewest instances, and EC2 places it in that zone's subnet.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/auto-scaling-benefits.html
    """
    ec2 = ctx.client("ec2")
    asc = ctx.client("autoscaling")
    ssm = ctx.client("ssm")
    left = ctx.time_left()
    wait_s = 600.0 if left is None else max(60.0, min(600.0, left / 3))

    zones = _two_zones(ec2)
    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"{_AMI_PARAM} resolved to {ami!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [_TAG]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_ids: list[str] = []
    subnet_of: dict[str, str] = {}
    for n, zone in enumerate(zones):
        sid = ec2.create_subnet(VpcId=vpc_id, CidrBlock=f"10.71.{n}.0/24", AvailabilityZone=zone,
                                TagSpecifications=[{"ResourceType": "subnet", "Tags": [_TAG]}],
                                )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda sid=sid: _delete_subnet(ec2, sid))
        subnet_ids.append(sid)
        subnet_of[zone] = sid

    lt_name = ctx.unique_name("sim2real-xsvc-azlt-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={
            "ImageId": ami, "InstanceType": _TYPE,
            "TagSpecifications": [{"ResourceType": "instance", "Tags": [_TAG]},
                                  {"ResourceType": "volume", "Tags": [_TAG]}],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_TAG]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))

    name = ctx.unique_name("sim2real-xsvc-azasg-")
    asc.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=2, DesiredCapacity=1,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "1"},
        VPCZoneIdentifier=",".join(subnet_ids),
        Tags=[{**_TAG, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(asc, ec2, name))

    first = _until(lambda: _in_service(asc, name), lambda m: len(m) == 1,
                   "the first instance reaching InService", wait_s)
    (first_id, first_zone), = first.items()
    assert first_zone in zones, f"the first instance is in {first_zone!r}, outside the group's {zones!r}"
    other_zone = next(z for z in zones if z != first_zone)

    asc.set_desired_capacity(AutoScalingGroupName=name, DesiredCapacity=2)
    both = _until(lambda: _in_service(asc, name), lambda m: len(m) == 2,
                  "the second instance reaching InService", wait_s)
    assert first_id in both, f"the scale-out replaced the first instance: members are {both!r}"
    (second_id, second_zone), = ((i, z) for i, z in both.items() if i != first_id)
    assert second_zone == other_zone, (
        f"the second instance launched in {second_zone!r}; the zone with no instance was "
        f"{other_zone!r} (the first is in {first_zone!r})"
    )

    placed = _ec2_placement(ec2, [first_id, second_id])
    assert placed == {first_id: (first_zone, subnet_of[first_zone]),
                      second_id: (other_zone, subnet_of[other_zone])}, (
        f"EC2 places the instances as {placed!r}; expected one per zone in that zone's subnet "
        f"{subnet_of!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
