"""eni-ipv6-prefix-count-and-explicit-prefix-land-in-subnet-slash64."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eni-ipv6-prefix-count-and-explicit-prefix-land-in-subnet-slash64"
GROUP = "ipv6-prefix-delegation"
SERVICES = ["ec2"]

_ENI_ID = re.compile(r"^eni-[0-9a-f]{8,17}$")
_VPC_ID = re.compile(r"^vpc-[0-9a-f]{8,17}$")
_SUBNET_ID = re.compile(r"^subnet-[0-9a-f]{8,17}$")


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


def _poll(fn, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = fn()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}")
        time.sleep(2)


def _tags(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _vpc_ipv6_block(ec2, vpc_id: str):
    vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
    for assoc in vpc.get("Ipv6CidrBlockAssociationSet", []):
        if assoc["Ipv6CidrBlockState"]["State"] == "associated":
            return assoc["Ipv6CidrBlock"]
    return None


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """In a dual-stack subnet, Ipv6PrefixCount=1 delegates one /80 inside the subnet's /64 and an
    explicit /80 is assigned exactly as asked; DescribeNetworkInterfaces echoes both.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-prefix-eni.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-v6pfx-")

    vpc_id = ec2.create_vpc(CidrBlock="10.40.0.0/16", AmazonProvidedIpv6CidrBlock=True,
                            TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert _VPC_ID.match(vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"

    vpc_block = ipaddress.IPv6Network(_poll(lambda: _vpc_ipv6_block(ec2, vpc_id),
                                            _wait_s(ctx, 180), "the VPC's IPv6 /56"))
    assert vpc_block.prefixlen == 56, f"Amazon-provided VPC block is {vpc_block}, expected a /56"
    subnet_block = next(vpc_block.subnets(new_prefix=64))

    subnet = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.40.0.0/24",
                               Ipv6CidrBlock=str(subnet_block),
                               TagSpecifications=_tags("subnet", name))["Subnet"]
    subnet_id = subnet["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
    assert _SUBNET_ID.match(subnet_id), f"CreateSubnet returned SubnetId {subnet_id!r}"

    counted = ec2.create_network_interface(
        SubnetId=subnet_id, Ipv6PrefixCount=1, Description=f"{name} counted",
        TagSpecifications=_tags("network-interface", name))["NetworkInterface"]
    counted_id = counted["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda e=counted_id: ec2.delete_network_interface(
        NetworkInterfaceId=e), "InvalidNetworkInterfaceID.NotFound"))
    assert _ENI_ID.match(counted_id), f"CreateNetworkInterface returned id {counted_id!r}"

    prefixes = [p["Ipv6Prefix"] for p in counted.get("Ipv6Prefixes", [])]
    assert len(prefixes) == 1, f"Ipv6PrefixCount=1 returned Ipv6Prefixes {prefixes!r}"
    delegated = ipaddress.IPv6Network(prefixes[0])
    assert delegated.prefixlen == 80, f"delegated prefix {delegated} is not a /80"
    assert delegated.subnet_of(subnet_block), (
        f"delegated prefix {delegated} is outside the subnet block {subnet_block}"
    )

    # An explicit /80 in the subnet that the counted request did not receive.
    wanted = ipaddress.IPv6Network((int(subnet_block.network_address) | 0x0A0B << 48, 80))
    assert wanted != delegated, f"chosen explicit prefix {wanted} equals the delegated one"
    explicit = ec2.create_network_interface(
        SubnetId=subnet_id, Ipv6Prefixes=[{"Ipv6Prefix": str(wanted)}],
        Description=f"{name} explicit",
        TagSpecifications=_tags("network-interface", name))["NetworkInterface"]
    explicit_id = explicit["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda e=explicit_id: ec2.delete_network_interface(
        NetworkInterfaceId=e), "InvalidNetworkInterfaceID.NotFound"))
    assert _ENI_ID.match(explicit_id), f"CreateNetworkInterface returned id {explicit_id!r}"
    got = [p["Ipv6Prefix"] for p in explicit.get("Ipv6Prefixes", [])]
    assert got == [str(wanted)], f"explicit Ipv6Prefixes {str(wanted)!r} came back as {got!r}"

    described = {
        e["NetworkInterfaceId"]: [p["Ipv6Prefix"] for p in e.get("Ipv6Prefixes", [])]
        for e in ec2.describe_network_interfaces(
            NetworkInterfaceIds=[counted_id, explicit_id])["NetworkInterfaces"]
    }
    assert described == {counted_id: [str(delegated)], explicit_id: [str(wanted)]}, (
        f"DescribeNetworkInterfaces prefixes {sorted(described.values())!r} differ from the "
        f"created {[str(delegated)], [str(wanted)]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
