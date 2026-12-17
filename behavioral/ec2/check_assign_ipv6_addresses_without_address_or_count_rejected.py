"""assign-ipv6-addresses-without-address-or-count-rejected."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assign-ipv6-addresses-without-address-or-count-rejected"
GROUP = "network-interface-ipv6"
SERVICES = ["ec2"]

_EXACTLY_ONE = ("Exactly one of ipv6Addresses or ipv6AddressCount or ipv6Prefixes or "
                "ipv6PrefixCount must be specified")


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _undo(fn, *gone):
    """Cleanup that treats only the resource's own not-found codes as already deleted."""

    def call():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _tag_spec(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK},
                                            {"Key": "Name", "Value": name}]}]


def _vpc_ipv6_block(ec2, vpc_id, budget_s=120.0):
    """The VPC's Amazon-provided IPv6 /56 once its association reports associated."""
    deadline = time.monotonic() + budget_s
    while True:
        vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
        for assoc in vpc.get("Ipv6CidrBlockAssociationSet", []):
            if assoc["Ipv6CidrBlockState"]["State"] == "associated":
                return assoc["Ipv6CidrBlock"]
        if time.monotonic() > deadline:
            raise AssertionError(f"VPC IPv6 block never associated: {vpc!r}")
        time.sleep(2)


def _eni_ipv6(ec2, eni_id):
    eni = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
    return {a["Ipv6Address"] for a in eni.get("Ipv6Addresses", [])}


def _wait_eni_ipv6(ec2, eni_id, want, budget_s=60.0):
    deadline = time.monotonic() + budget_s
    while True:
        have = _eni_ipv6(ec2, eni_id)
        if have == want:
            return have
        if time.monotonic() > deadline:
            raise AssertionError(f"interface IPv6 set is {sorted(have)!r}, expected {sorted(want)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssignIpv6Addresses naming neither addresses nor a count is refused and assigns nothing;
    the same interface then takes one address when a count of 1 is given.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ipv6-none-")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the region reported no available availability zone"

    vpc_id = ec2.create_vpc(CidrBlock="10.42.0.0/16", AmazonProvidedIpv6CidrBlock=True,
                            TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    block = ipaddress.IPv6Network(_vpc_ipv6_block(ec2, vpc_id))
    assert block.prefixlen == 56, f"Amazon-provided VPC IPv6 block is {block}, expected a /56"
    subnet64 = next(block.subnets(new_prefix=64))

    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.42.1.0/24",
                                  Ipv6CidrBlock=str(subnet64), AvailabilityZone=zones[0],
                                  TagSpecifications=_tag_spec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id, Description=name,
        TagSpecifications=_tag_spec("network-interface", name))["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
                         "InvalidNetworkInterfaceID.NotFound"))
    assert eni_id.startswith("eni-"), f"network interface id {eni_id!r} lacks the eni- prefix"
    assert _eni_ipv6(ec2, eni_id) == set(), "a new interface created without IPv6 already has some"

    code, message = _refusal(lambda: ec2.assign_ipv6_addresses(NetworkInterfaceId=eni_id))
    assert (code, message) == ("InvalidParameterCombination", _EXACTLY_ONE), (
        f"refusal was {code!r}: {message!r}"
    )
    assert _eni_ipv6(ec2, eni_id) == set(), "the refused request still assigned an IPv6 address"

    assigned = ec2.assign_ipv6_addresses(NetworkInterfaceId=eni_id, Ipv6AddressCount=1)
    new = assigned["AssignedIpv6Addresses"]
    assert len(new) == 1, f"a count of 1 assigned {new!r}"
    assert ipaddress.IPv6Address(new[0]) in subnet64, f"{new[0]!r} is outside the subnet {subnet64}"
    _wait_eni_ipv6(ec2, eni_id, set(new))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
