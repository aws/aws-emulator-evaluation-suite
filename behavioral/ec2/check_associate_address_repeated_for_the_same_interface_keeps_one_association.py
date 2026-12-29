"""associate-address-repeated-for-the-same-interface-keeps-one-association."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-address-repeated-for-the-same-interface-keeps-one-association"
GROUP = "elastic-ip"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags(name: str, kind: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "1"}, {"Key": "Name", "Value": name}]}]


def _first_zone(ec2) -> str:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region lists no available availability zone"
    return zones[0]


def _until(read, done, what: str, ctx, cap_s: float = 120.0):
    """Read until ``done(value)``; raise with the last value once the deadline passes."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not observed in {cap:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _address(ec2, allocation_id: str) -> dict:
    """The address, or an empty dict while a fresh allocation is not yet visible."""
    try:
        return ec2.describe_addresses(AllocationIds=[allocation_id])["Addresses"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidAllocationID.NotFound":
            return {}
        raise


def _interface(ec2, eni_id: str) -> dict:
    return ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AssociateAddress is idempotent without a client token: repeating the same association of an
    Elastic IP to the same network interface succeeds and leaves that one association in place.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-eiprep-")
    zone = _first_zone(ec2)

    vpc_id = ec2.create_vpc(CidrBlock="10.186.0.0/16", TagSpecifications=_tags(name, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    igw_id = ec2.create_internet_gateway(TagSpecifications=_tags(name, "internet-gateway"))["InternetGateway"][
        "InternetGatewayId"
    ]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id), "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
            "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound",
        )
    )
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.186.8.0/24", AvailabilityZone=zone, TagSpecifications=_tags(name, "subnet")
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id, Description=name, TagSpecifications=_tags(name, "network-interface")
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id), "InvalidNetworkInterfaceID.NotFound")
    )
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni_id), f"CreateNetworkInterface must return an eni- id, got {eni_id!r}"

    alloc = ec2.allocate_address(Domain="vpc", TagSpecifications=_tags(name, "elastic-ip"))
    allocation_id = alloc["AllocationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.release_address(AllocationId=allocation_id), "InvalidAllocationID.NotFound"))
    assert re.fullmatch(r"eipalloc-[0-9a-f]{8,17}", allocation_id), f"AllocateAddress returned {allocation_id!r}"
    public_ip = alloc["PublicIp"]

    first = ec2.associate_address(AllocationId=allocation_id, NetworkInterfaceId=eni_id)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_address(AssociationId=first), "InvalidAssociationID.NotFound"))
    assert re.fullmatch(r"eipassoc-[0-9a-f]{8,17}", first), f"AssociateAddress returned {first!r}"

    second = ec2.associate_address(AllocationId=allocation_id, NetworkInterfaceId=eni_id)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_address(AssociationId=second), "InvalidAssociationID.NotFound"))
    assert second == first, f"the repeated association should return the first association {first!r}, got {second!r}"

    addr = _until(
        lambda: _address(ec2, allocation_id),
        lambda a: a.get("NetworkInterfaceId") == eni_id and a.get("AssociationId") == first,
        f"address {allocation_id} bound to {eni_id}",
        ctx,
    )
    bound = (addr.get("AssociationId"), addr.get("NetworkInterfaceId"), addr["PublicIp"])
    assert bound == (first, eni_id, public_ip), (
        f"DescribeAddresses should show {(first, eni_id, public_ip)!r}, got {bound!r}"
    )
    eni = _until(
        lambda: _interface(ec2, eni_id),
        lambda e: e.get("Association", {}).get("AssociationId") == first,
        f"interface {eni_id} carrying {public_ip}",
        ctx,
    )
    seen = (eni["Association"].get("AllocationId"), eni["Association"].get("AssociationId"))
    assert seen == (allocation_id, first), (
        f"the interface's association should be {(allocation_id, first)!r}, got {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
