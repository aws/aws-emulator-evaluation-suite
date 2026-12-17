"""run-instances-max-count-beyond-free-addresses-launches-what-fits."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-max-count-beyond-free-addresses-launches-what-fits"
GROUP = "instance-launch"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_VPC_CIDR = "10.61.0.0/24"
# A /28 holds 16 addresses, five of which AWS reserves in every subnet.
_SUBNET_CIDR = "10.61.0.0/28"
_USABLE = 16 - 5
_HELD_SECONDARY = 8
_FREE = _USABLE - 1 - _HELD_SECONDARY
_ASKED = _FREE + 2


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


def _until(ctx, read, ok, what: str, cap_s: float = 600.0):
    """Poll ``read()`` until ``ok`` holds for it; raise with the last value at the deadline."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {cap:.0f}s, last read {value!r}")
        time.sleep(2.0)


def _retry_busy(fn, busy: str, gone: str) -> None:
    """Delete once its dependants are released: back off on ``busy``, return on ``gone``."""
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != busy or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 30.0))


def _tags(kind: str):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "max-count-free-addresses"}]}]


def _amazon_linux(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert images, "no public Amazon Linux 2023 x86_64 image is listed in this Region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered and z.get("ZoneType", "availability-zone") == "availability-zone")
    assert zones, f"no available zone offers {_TYPE}; offered {sorted(offered)!r}"
    return zones[0]


def _free_addresses(ec2, subnet_id: str) -> int:
    return ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"][0]["AvailableIpAddressCount"]


def _in_subnet(ec2, subnet_id: str) -> set:
    pages = ec2.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "subnet-id", "Values": [subnet_id]},
        {"Name": "instance-state-name", "Values": ["pending", "running"]}])
    return {i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"]}


def _terminate_all(ctx, ec2, ids: list) -> None:
    try:
        ec2.terminate_instances(InstanceIds=ids)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise

    def states():
        reservations = ec2.describe_instances(InstanceIds=ids)["Reservations"]
        return {i["InstanceId"]: i["State"]["Name"] for r in reservations for i in r["Instances"]}

    _until(ctx, states, lambda s: len(s) == len(ids) and set(s.values()) == {"terminated"},
           f"instances {ids!r} terminated")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """When MaxCount asks for more instances than a subnet has free addresses, RunInstances launches
    as many as fit above MinCount, one per free address, and leaves the subnet with none free.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RunInstances.html
    """
    ec2 = ctx.client("ec2")
    zone = _zone(ec2)
    image_id = _amazon_linux(ec2)

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=_tags("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_busy(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                       "DependencyViolation", "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"vpc id {vpc_id!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zone,
                                  TagSpecifications=_tags("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_busy(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                       "DependencyViolation", "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"subnet id {subnet_id!r}"

    holder = ec2.create_network_interface(
        SubnetId=subnet_id, SecondaryPrivateIpAddressCount=_HELD_SECONDARY,
        Description="sim2real address holder", TagSpecifications=_tags("network-interface"),
    )["NetworkInterface"]
    holder_id = holder["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=holder_id),
                             "InvalidNetworkInterfaceID.NotFound"))
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", holder_id), f"network interface id {holder_id!r}"
    held = {a["PrivateIpAddress"] for a in holder["PrivateIpAddresses"]}
    assert len(held) == 1 + _HELD_SECONDARY, f"the holder interface took {sorted(held)!r}"
    _until(ctx, lambda: _free_addresses(ec2, subnet_id), lambda n: n == _FREE,
           f"subnet {subnet_id} reporting {_FREE} free addresses")

    launched = ec2.run_instances(
        ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=_ASKED, SubnetId=subnet_id,
        TagSpecifications=_tags("instance") + _tags("volume"),
    )["Instances"]
    ids = sorted(i["InstanceId"] for i in launched)
    ctx.on_cleanup(lambda: _terminate_all(ctx, ec2, ids))
    shapeless = [i for i in ids if not re.fullmatch(r"i-[0-9a-f]{8,17}", i)]
    assert not shapeless, f"launched instance ids not of the i- form: {shapeless!r}"

    assert len(ids) == _FREE, (
        f"MaxCount {_ASKED} with {_FREE} free addresses must launch {_FREE} instances, got {len(ids)}"
    )
    addresses = {i["PrivateIpAddress"] for i in launched}
    assert len(addresses) == _FREE and not addresses & held, (
        f"each launched instance must take its own free address outside {sorted(held)!r}, "
        f"got {sorted(addresses)!r}"
    )
    listed = _until(ctx, lambda: _in_subnet(ec2, subnet_id), lambda s: s == set(ids),
                    f"subnet {subnet_id} listing exactly the launched instances")
    assert listed == set(ids), f"the subnet lists {sorted(listed)!r}, expected {ids!r}"
    _until(ctx, lambda: _free_addresses(ec2, subnet_id), lambda n: n == 0,
           f"subnet {subnet_id} reporting no free addresses after the launch")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
