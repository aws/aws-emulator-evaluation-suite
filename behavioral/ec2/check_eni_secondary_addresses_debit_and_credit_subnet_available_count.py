"""eni-secondary-addresses-debit-and-credit-subnet-available-count."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eni-secondary-addresses-debit-and-credit-subnet-available-count"
GROUP = "private-ip-accounting"
SERVICES = ["ec2"]

_ENI_ID = re.compile(r"^eni-[0-9a-f]{8,17}$")
_VPC_ID = re.compile(r"^vpc-[0-9a-f]{8,17}$")
_SUBNET_ID = re.compile(r"^subnet-[0-9a-f]{8,17}$")
_SUBNET_CIDR = "10.42.7.0/28"
# AWS reserves the first four addresses and the last one of every subnet.
_RESERVED = 5


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return max(30.0, min(cap, (left if left is not None else cap) - 60.0))


def _tags(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _available(ec2, subnet_id: str) -> int:
    return ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"][0]["AvailableIpAddressCount"]


def _count_reaches(ctx, ec2, subnet_id: str, want: int, what: str) -> None:
    """Poll AvailableIpAddressCount until it equals ``want``; the count is updated asynchronously."""
    deadline = time.monotonic() + _wait_s(ctx, 120)
    while True:
        seen = _available(ec2, subnet_id)
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: AvailableIpAddressCount stayed {seen}, expected {want}")
        time.sleep(2)


def _private_ips(ec2, eni_id: str) -> list:
    eni = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
    return sorted((p["PrivateIpAddress"], p["Primary"]) for p in eni["PrivateIpAddresses"])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An interface with two secondary addresses takes three from the subnet's available count;
    unassigning both secondaries removes them from the interface and returns two to the count.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/subnet-sizing.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ipacct-")

    vpc_id = ec2.create_vpc(CidrBlock="10.42.0.0/16",
                            TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert _VPC_ID.match(vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"

    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=_SUBNET_CIDR,
                                  TagSpecifications=_tags("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
    assert _SUBNET_ID.match(subnet_id), f"CreateSubnet returned SubnetId {subnet_id!r}"

    empty = ipaddress.IPv4Network(_SUBNET_CIDR).num_addresses - _RESERVED
    _count_reaches(ctx, ec2, subnet_id, empty, "a new /28")

    eni = ec2.create_network_interface(
        SubnetId=subnet_id, SecondaryPrivateIpAddressCount=2,
        TagSpecifications=_tags("network-interface", name))["NetworkInterface"]
    eni_id = eni["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda e=eni_id: ec2.delete_network_interface(NetworkInterfaceId=e),
                             "InvalidNetworkInterfaceID.NotFound"))
    assert _ENI_ID.match(eni_id), f"CreateNetworkInterface returned id {eni_id!r}"

    created = sorted((p["PrivateIpAddress"], p["Primary"]) for p in eni["PrivateIpAddresses"])
    secondaries = [ip for ip, primary in created if not primary]
    primaries = [ip for ip, primary in created if primary]
    assert len(primaries) == 1 and len(secondaries) == 2, (
        f"SecondaryPrivateIpAddressCount=2 produced addresses {created!r}"
    )
    subnet = ipaddress.IPv4Network(_SUBNET_CIDR)
    assert all(ipaddress.IPv4Address(ip) in subnet for ip, _ in created), (
        f"addresses {created!r} are not all inside {_SUBNET_CIDR}"
    )
    assert _private_ips(ec2, eni_id) == created, (
        f"DescribeNetworkInterfaces lists {_private_ips(ec2, eni_id)!r}, created {created!r}"
    )
    _count_reaches(ctx, ec2, subnet_id, empty - 3, "after an interface with two secondaries")

    answer = ec2.unassign_private_ip_addresses(NetworkInterfaceId=eni_id,
                                               PrivateIpAddresses=secondaries)
    assert answer["ResponseMetadata"]["HTTPStatusCode"] == 200, f"unassign answered {answer!r}"

    deadline = time.monotonic() + _wait_s(ctx, 60)
    remaining = _private_ips(ec2, eni_id)
    while remaining != [(primaries[0], True)] and time.monotonic() < deadline:
        time.sleep(2)
        remaining = _private_ips(ec2, eni_id)
    assert remaining == [(primaries[0], True)], (
        f"after unassigning {secondaries!r} the interface lists {remaining!r}"
    )
    _count_reaches(ctx, ec2, subnet_id, empty - 1, "after unassigning both secondaries")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
