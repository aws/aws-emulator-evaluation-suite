"""run-instances-placement-zone-id-outside-subnet-zone-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-placement-zone-id-outside-subnet-zone-rejected"
GROUP = "placement"
SERVICES = ["ec2"]

_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_SUBNET_ID = re.compile(r"subnet-[0-9a-f]{8,17}")


def _guarded(fn):
    """A cleanup that returns only when the resource is already gone; any other failure raises."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in (
                "InvalidVpcID.NotFound", "InvalidSubnetID.NotFound", "InvalidGroup.NotFound",
            ):
                raise

    return run_it


def _two_zones(ec2) -> list[tuple[str, str]]:
    """Two available zones that offer the instance type, as (name, zone id)."""
    offered = set()
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}]):
        offered.update(o["Location"] for o in page["InstanceTypeOfferings"])
    zones = sorted(
        (z["ZoneName"], z["ZoneId"]) for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert len(zones) >= 2, f"need two available zones offering {_TYPE}, found {zones!r}"
    return zones[:2]


def _end_instances(ctx, ec2, ids: list[str]) -> None:
    """Terminate ``ids`` and poll until every one reads terminated, so the network can go after."""
    ec2.terminate_instances(InstanceIds=ids)
    deadline = time.monotonic() + max(120.0, min((ctx.time_left() or 900.0), 540.0))
    while True:
        states = sorted({i["State"]["Name"] for r in ec2.describe_instances(InstanceIds=ids)[
            "Reservations"] for i in r["Instances"]})
        if states == ["terminated"]:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instances {ids!r} still {states!r}; the network is left in place")
        time.sleep(2)


def _launch(ctx, ec2, **kwargs) -> dict:
    """RunInstances, with every launched instance's termination registered before anything else."""
    resp = ec2.run_instances(**kwargs)
    ids = [i["InstanceId"] for i in resp.get("Instances", [])]
    if ids:
        ctx.on_cleanup(lambda ids=ids: _end_instances(ctx, ec2, ids))
    return resp


def _refused(ctx, ec2, **kwargs) -> tuple[str, str]:
    """The (code, message) RunInstances answers; a launch it accepts is cleaned up and raises."""
    try:
        resp = _launch(ctx, ec2, **kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"RunInstances was expected to be refused but launched {resp.get('Instances')!r}")


def _in_subnet(ec2, subnet_id: str) -> list[str]:
    """Ids of every instance DescribeInstances lists in ``subnet_id``, all pages."""
    found = []
    for page in ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]):
        found.extend(i["InstanceId"] for r in page["Reservations"] for i in r["Instances"])
    return found


def _described(ctx, ec2, instance_id: str) -> dict:
    """The instance as DescribeInstances reports it, polled through the launch's read lag."""
    deadline = time.monotonic() + max(60.0, min((ctx.time_left() or 900.0) - 300.0, 180.0))
    while True:
        try:
            return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"DescribeInstances never listed the launched instance {instance_id!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A subnet in one zone with Placement.AvailabilityZoneId of another is refused, dry run or launch,
    naming the other zone by its name; no instance is left in the subnet, and the subnet's own
    zone id passes the dry run and launches into that zone."""
    ec2 = ctx.client("ec2")
    (zone_a, id_a), (zone_b, id_b) = _two_zones(ec2)
    label = ctx.unique_name("sim2real-behav-pzid")
    tag_specs = [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": label}]}
                 for kind in ("instance", "volume")]

    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": label}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_guarded(lambda: ec2.delete_vpc(VpcId=vpc_id)))
    assert vpc_id.startswith("vpc-") and len(vpc_id) == 21, f"unexpected VPC id shape {vpc_id!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.61.4.0/24", AvailabilityZone=zone_a,
                                  TagSpecifications=[{"ResourceType": "subnet", "Tags": [
                                      {"Key": "Name", "Value": label}]}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_guarded(lambda: ec2.delete_subnet(SubnetId=subnet_id)))
    assert subnet_id.startswith("subnet-") and len(subnet_id) == 24, f"unexpected subnet id {subnet_id!r}"
    group_id = ec2.create_security_group(
        GroupName=label, Description="no inbound rules", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "Name", "Value": label}]}],
    )["GroupId"]
    ctx.on_cleanup(_guarded(lambda: ec2.delete_security_group(GroupId=group_id)))
    assert group_id.startswith("sg-") and len(group_id) == 20, f"unexpected group id {group_id!r}"

    base = {"ImageId": _IMAGE, "InstanceType": _TYPE, "MinCount": 1, "MaxCount": 1,
            "SubnetId": subnet_id, "SecurityGroupIds": [group_id], "TagSpecifications": tag_specs}

    control = _refused(ctx, ec2, DryRun=True, Placement={"AvailabilityZoneId": id_a}, **base)
    assert control == ("DryRunOperation", "Request would have succeeded, but DryRun flag is set."), (
        f"a dry run naming the subnet's own zone id {id_a!r} must pass its checks, got {control!r}"
    )

    for attempt, kwargs in (("dry run", {"DryRun": True}), ("launch", {})):
        code, message = _refused(ctx, ec2, Placement={"AvailabilityZoneId": id_b}, **kwargs, **base)
        assert code == "InvalidParameterValue", f"{attempt} with zone id {id_b!r}: code {code!r} ({message!r})"
        head = f"Value ({zone_b}) for parameter availabilityZone is invalid. Subnet '"
        tail = f"' is in the availability zone {zone_a}"
        assert message.startswith(head) and message.endswith(tail), (
            f"{attempt}: the message must name the requested zone {zone_b!r} and the subnet's zone "
            f"{zone_a!r}, got {message!r}"
        )
        named = message[len(head):-len(tail)]
        assert _SUBNET_ID.fullmatch(named), f"{attempt}: the message must name a subnet id, names {named!r}"
    stray = _in_subnet(ec2, subnet_id)
    assert stray == [], f"the refused launches must leave the subnet empty, it lists {stray!r}"

    launched = _launch(ctx, ec2, Placement={"AvailabilityZoneId": id_a}, **base)["Instances"]
    assert len(launched) == 1, f"the control launch must start one instance, got {launched!r}"
    instance_id = launched[0]["InstanceId"]
    assert instance_id.startswith("i-") and len(instance_id) == 19, f"unexpected instance id {instance_id!r}"
    placement = _described(ctx, ec2, instance_id)["Placement"]
    got = (placement.get("AvailabilityZone"), placement.get("AvailabilityZoneId"))
    assert got == (zone_a, id_a), f"the control instance must sit in {(zone_a, id_a)!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
