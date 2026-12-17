"""run-instances-client-token-is-scoped-to-the-subnet-zone."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-client-token-is-scoped-to-the-subnet-zone"
GROUP = "idempotency"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_spec(name: str, kind: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "1"}, {"Key": "Name", "Value": name}]}]


def _two_zones(ec2) -> list:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [_TYPE]}]
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert len(usable) >= 2, f"two available zones must offer {_TYPE!r}, found {usable!r}"
    return usable[:2]


def _terminate_all(ec2, ids: set) -> None:
    """Terminate every instance launched under the token and wait until all are gone."""
    if not ids:
        return
    try:
        ec2.terminate_instances(InstanceIds=sorted(ids))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
    _until(lambda: _states(ec2, sorted(ids)), lambda st: set(st) <= {"terminated"},
           "every instance to reach terminated", budget_s=400.0)


def _states(ec2, ids: list) -> list:
    """Each instance's state name; one not yet described reads as pending."""
    try:
        reservations = ec2.describe_instances(InstanceIds=ids)["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return ["pending"]
    return [i["State"]["Name"] for r in reservations for i in r["Instances"]]


def _until(read, ok, what: str, budget_s: float = 120.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A RunInstances ClientToken given with a SubnetId is idempotent per Availability Zone: a retry
    in the same subnet returns the first instance, the same token in another zone's subnet launches
    a second one there, and a retry there returns that second instance.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-zidem-")
    zone_a, zone_b = _two_zones(ec2)
    image_id = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"the public image parameter must hold an ami- id, got {image_id!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.171.0.0/16", TagSpecifications=_tag_spec(name, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc must return a vpc- id, got {vpc_id!r}"
    subnets = {}
    for zone, cidr in ((zone_a, "10.171.10.0/24"), (zone_b, "10.171.20.0/24")):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone, TagSpecifications=_tag_spec(name, "subnet")
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", sid), f"CreateSubnet must return a subnet- id, got {sid!r}"
        subnets[zone] = sid

    launched: set = set()
    ctx.on_cleanup(lambda: _terminate_all(ec2, launched))
    token = name

    def launch(zone: str) -> dict:
        reservation = ec2.run_instances(
            ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnets[zone],
            ClientToken=token, TagSpecifications=_tag_spec(name, "instance"),
        )
        ids = [i["InstanceId"] for i in reservation["Instances"]]
        launched.update(ids)
        assert len(ids) == 1 and re.fullmatch(r"i-[0-9a-f]{8,17}", ids[0]), (
            f"RunInstances with MaxCount=1 must return one i- id, got {ids!r}"
        )
        return reservation["Instances"][0]

    first = launch(zone_a)
    retry_a = launch(zone_a)
    assert retry_a["InstanceId"] == first["InstanceId"], (
        f"a retry in the same subnet must return the original instance, got a different one "
        f"({len(launched)} distinct ids launched under the token)"
    )
    second = launch(zone_b)
    assert second["InstanceId"] != first["InstanceId"], (
        "the same ClientToken in a subnet of another zone must launch a new instance, "
        "but it returned the first zone's instance"
    )
    assert second["Placement"]["AvailabilityZone"] == zone_b, (
        f"the second instance must be placed in {zone_b!r}, got {second['Placement']!r}"
    )
    retry_b = launch(zone_b)
    assert retry_b["InstanceId"] == second["InstanceId"], (
        "a retry in the second zone must return that zone's instance, got a different one"
    )
    assert len(launched) == 2, f"four calls under one token must leave two instances, got {len(launched)}"

    def by_token() -> dict:
        pages = ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "client-token", "Values": [token]}, {"Name": "vpc-id", "Values": [vpc_id]}]
        )
        return {
            i["InstanceId"]: (i["Placement"]["AvailabilityZone"], i["SubnetId"], i.get("ClientToken"))
            for p in pages for r in p["Reservations"] for i in r["Instances"]
        }

    want = {
        first["InstanceId"]: (zone_a, subnets[zone_a], token),
        second["InstanceId"]: (zone_b, subnets[zone_b], token),
    }
    _until(by_token, lambda v: v == want, "DescribeInstances by client-token to list one instance per zone")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
