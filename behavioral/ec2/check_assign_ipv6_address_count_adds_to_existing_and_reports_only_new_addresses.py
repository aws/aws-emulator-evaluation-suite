"""assign-ipv6-address-count-adds-to-existing-and-reports-only-new-addresses."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assign-ipv6-address-count-adds-to-existing-and-reports-only-new-addresses"
GROUP = "network-interface-ipv6"
SERVICES = ["ec2"]


def _drop(fn, *gone_codes):
    def runner():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return runner


def _tagging(kind, label):
    return [{"ResourceType": kind,
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]}]


def _amazon_block(ec2, vpc_id, budget_s=120.0):
    limit = time.monotonic() + budget_s
    while True:
        assoc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0].get("Ipv6CidrBlockAssociationSet", [])
        live = [a["Ipv6CidrBlock"] for a in assoc if a["Ipv6CidrBlockState"]["State"] == "associated"]
        if live:
            return ipaddress.IPv6Network(live[0])
        if time.monotonic() > limit:
            raise AssertionError(f"VPC IPv6 association never completed: {assoc!r}")
        time.sleep(2)


def _settled_addresses(ec2, eni_id, size, budget_s=60.0):
    """The interface's IPv6 address set once it holds ``size`` addresses."""
    limit = time.monotonic() + budget_s
    while True:
        nic = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
        held = {a["Ipv6Address"] for a in nic.get("Ipv6Addresses", [])}
        if len(held) == size:
            return held
        if time.monotonic() > limit:
            raise AssertionError(f"interface holds {sorted(held)!r}, expected {size} addresses")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A second count-based assignment adds addresses beside those already on the interface, and its
    answer names only the addresses it added, all inside the subnet's IPv6 range.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ipv6-add-")
    azs = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert azs, "the region lists no available availability zone"

    vpc_id = ec2.create_vpc(CidrBlock="10.63.0.0/16", AmazonProvidedIpv6CidrBlock=True,
                            TagSpecifications=_tagging("vpc", label))["Vpc"]["VpcId"]
    ctx.on_cleanup(_drop(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    net = list(_amazon_block(ec2, vpc_id).subnets(new_prefix=64))[2]
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.63.2.0/24", Ipv6CidrBlock=str(net),
                                  AvailabilityZone=azs[0],
                                  TagSpecifications=_tagging("subnet", label))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_drop(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    # The interface starts with one address, taken from the subnet at creation.
    created = ec2.create_network_interface(
        SubnetId=subnet_id, Description=label, Ipv6AddressCount=1,
        TagSpecifications=_tagging("network-interface", label))["NetworkInterface"]
    eni_id = created["NetworkInterfaceId"]
    ctx.on_cleanup(_drop(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
                         "InvalidNetworkInterfaceID.NotFound"))
    assert eni_id.startswith("eni-"), f"interface id {eni_id!r} is not of the eni- form"
    before = _settled_addresses(ec2, eni_id, 1)

    added = ec2.assign_ipv6_addresses(NetworkInterfaceId=eni_id, Ipv6AddressCount=2)
    reported = set(added["AssignedIpv6Addresses"])
    assert len(added["AssignedIpv6Addresses"]) == 2 and len(reported) == 2, (
        f"a count of 2 reported {added['AssignedIpv6Addresses']!r}"
    )
    assert not reported & before, f"the answer repeats the existing address {sorted(before)!r}"
    outside = [a for a in reported if ipaddress.IPv6Address(a) not in net]
    assert outside == [], f"addresses {outside!r} fall outside the subnet range {net}"

    after = _settled_addresses(ec2, eni_id, 3)
    assert after == before | reported, (
        f"interface holds {sorted(after)!r}, expected the first {sorted(before)!r} plus "
        f"{sorted(reported)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
