"""run-instances-min-count-beyond-free-addresses-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-min-count-beyond-free-addresses-rejected"
GROUP = "instance-launch"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_NET = "10.62.0.0/24"
# Of a /28's sixteen addresses AWS keeps five; the holder interface below takes nine more.
_SUBNET = "10.62.0.0/28"
_SECONDARIES = 8
_LEFT = 16 - 5 - (1 + _SECONDARIES)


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


def _poll(ctx, read, ok, what: str, cap_s: float = 600.0):
    """Read until ``ok(value)``; past the deadline, raise with the last value read."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {cap:.0f}s; last value {value!r}")
        time.sleep(2.0)


def _delete_when_free(fn, busy: str, gone: str) -> None:
    """One delete, repeated with backoff only while ``busy`` says a dependant still holds it."""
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


def _spec(kind: str):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "min-count-free-addresses"}]}]


def _image(ec2) -> str:
    found = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert found, "this Region lists no public Amazon Linux 2023 x86_64 image"
    return max(found, key=lambda i: i["CreationDate"])["ImageId"]


def _launch_zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered and z.get("ZoneType", "availability-zone") == "availability-zone")
    assert zones, f"no available zone offers {_TYPE}; offerings {sorted(offered)!r}"
    return zones[0]


def _available(ec2, subnet_id: str) -> int:
    return ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"][0]["AvailableIpAddressCount"]


def _live_instances(ec2, subnet_id: str) -> set:
    pages = ec2.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "subnet-id", "Values": [subnet_id]},
        {"Name": "instance-state-name", "Values": ["pending", "running"]}])
    return {i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"]}


def _terminate(ctx, ec2, ids: list) -> None:
    try:
        ec2.terminate_instances(InstanceIds=ids)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise

    def read():
        reservations = ec2.describe_instances(InstanceIds=ids)["Reservations"]
        return {i["InstanceId"]: i["State"]["Name"] for r in reservations for i in r["Instances"]}

    _poll(ctx, read, lambda s: len(s) == len(ids) and set(s.values()) == {"terminated"},
          f"instances {ids!r} terminated")


def _expect_refused(ctx, ec2, fn, code: str, message: str) -> None:
    """Assert ``fn`` is refused with exactly ``(code, message)``; a launch that succeeds is torn
    down, then fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        assert got == (code, message), f"expected {(code, message)!r}, the launch answered {got!r}"
        return
    ids = [i["InstanceId"] for i in result["Instances"]]
    ctx.on_cleanup(lambda: _terminate(ctx, ec2, ids))
    raise AssertionError(f"the launch was expected to be refused, but it started {ids!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances refuses a MinCount above a subnet's free addresses and launches none at all,
    while the same launch with MinCount equal to the free addresses succeeds.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RunInstances.html
    """
    ec2 = ctx.client("ec2")
    zone = _launch_zone(ec2)
    image_id = _image(ec2)

    vpc_id = ec2.create_vpc(CidrBlock=_NET, TagSpecifications=_spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_when_free(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                             "DependencyViolation", "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"vpc id {vpc_id!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=_SUBNET, AvailabilityZone=zone,
                                  TagSpecifications=_spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_when_free(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                             "DependencyViolation", "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"subnet id {subnet_id!r}"
    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id, SecondaryPrivateIpAddressCount=_SECONDARIES,
        Description="sim2real holds subnet addresses", TagSpecifications=_spec("network-interface"),
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
                             "InvalidNetworkInterfaceID.NotFound"))
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni_id), f"network interface id {eni_id!r}"
    _poll(ctx, lambda: _available(ec2, subnet_id), lambda n: n == _LEFT,
          f"subnet {subnet_id} with {_LEFT} addresses free")

    def launch(count: int):
        return ec2.run_instances(
            ImageId=image_id, InstanceType=_TYPE, MinCount=count, MaxCount=count,
            SubnetId=subnet_id, TagSpecifications=_spec("instance") + _spec("volume"))

    _expect_refused(
        ctx, ec2, lambda: launch(_LEFT + 1), "InsufficientFreeAddressesInSubnet",
        f"There are not enough free addresses in subnet '{subnet_id}' to satisfy the requested "
        f"number of instances.",
    )
    assert _live_instances(ec2, subnet_id) == set(), "a refused launch must leave no instance in the subnet"
    left = _available(ec2, subnet_id)
    assert left == _LEFT, f"a refused launch must hold no address; {left} of {_LEFT} remain free"

    control = launch(_LEFT)["Instances"]
    ids = sorted(i["InstanceId"] for i in control)
    ctx.on_cleanup(lambda: _terminate(ctx, ec2, ids))
    shapeless = [i for i in ids if not re.fullmatch(r"i-[0-9a-f]{8,17}", i)]
    assert not shapeless, f"control instance ids not of the i- form: {shapeless!r}"
    assert len(ids) == _LEFT, f"MinCount {_LEFT} with {_LEFT} free addresses launched {len(ids)}"
    _poll(ctx, lambda: _live_instances(ec2, subnet_id), lambda s: s == set(ids),
          f"subnet {subnet_id} listing the {_LEFT} launched instances")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
