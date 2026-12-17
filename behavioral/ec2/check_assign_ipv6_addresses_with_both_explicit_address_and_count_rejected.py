"""assign-ipv6-addresses-with-both-explicit-address-and-count-rejected."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assign-ipv6-addresses-with-both-explicit-address-and-count-rejected"
GROUP = "network-interface-ipv6"
SERVICES = ["ec2"]

_ONE_FORM_ONLY = ("Exactly one of ipv6Addresses or ipv6AddressCount or ipv6Prefixes or "
                  "ipv6PrefixCount must be specified")


def _refused(call):
    """The (code, message) pair a refused call raises; an accepted call is itself a failure."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, returning {result!r}")


def _cleanup(delete, *missing_codes):
    def go():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return go


def _labels(resource_type, label):
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]}]


def _associated_block(ec2, vpc_id, budget_s=120.0):
    """Wait for the Amazon-provided IPv6 block on the VPC and return it."""
    stop = time.monotonic() + budget_s
    while True:
        sets = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0].get("Ipv6CidrBlockAssociationSet", [])
        ready = [s["Ipv6CidrBlock"] for s in sets if s["Ipv6CidrBlockState"]["State"] == "associated"]
        if ready:
            return ipaddress.IPv6Network(ready[0])
        if time.monotonic() > stop:
            raise AssertionError(f"no associated IPv6 block on the VPC after {budget_s}s: {sets!r}")
        time.sleep(2)


def _addresses_on(ec2, eni_id):
    nic = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
    return sorted(a["Ipv6Address"] for a in nic.get("Ipv6Addresses", []))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssignIpv6Addresses that names an explicit address and also a count is refused, leaving the
    interface without IPv6; the explicit address alone is then assigned exactly as named.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ipv6-both-")
    azs = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert azs, "no availability zone in the region is available"

    vpc = ec2.create_vpc(CidrBlock="10.77.0.0/16", AmazonProvidedIpv6CidrBlock=True,
                         TagSpecifications=_labels("vpc", label))["Vpc"]["VpcId"]
    ctx.on_cleanup(_cleanup(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    vpc_block = _associated_block(ec2, vpc)
    subnet_block = list(vpc_block.subnets(new_prefix=64))[1]

    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.77.8.0/24", AvailabilityZone=azs[-1],
                               Ipv6CidrBlock=str(subnet_block),
                               TagSpecifications=_labels("subnet", label))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_cleanup(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))

    nic = ec2.create_network_interface(
        SubnetId=subnet, Description=label,
        TagSpecifications=_labels("network-interface", label))["NetworkInterface"]
    eni_id = nic["NetworkInterfaceId"]
    ctx.on_cleanup(_cleanup(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
                            "InvalidNetworkInterfaceID.NotFound"))
    assert eni_id.startswith("eni-"), f"interface id {eni_id!r} is not of the eni- form"

    # The first four addresses of a subnet's IPv6 range are reserved; pick one well past them.
    wanted = str(subnet_block.network_address + 0x2A)

    got = _refused(lambda: ec2.assign_ipv6_addresses(
        NetworkInterfaceId=eni_id, Ipv6Addresses=[wanted], Ipv6AddressCount=1))
    assert got == ("InvalidParameterCombination", _ONE_FORM_ONLY), f"refusal was {got!r}"
    after_refusal = _addresses_on(ec2, eni_id)
    assert after_refusal == [], f"the refused request left IPv6 addresses {after_refusal!r}"

    answer = ec2.assign_ipv6_addresses(NetworkInterfaceId=eni_id, Ipv6Addresses=[wanted])
    assert answer["AssignedIpv6Addresses"] == [wanted], (
        f"assigning {wanted!r} reported {answer['AssignedIpv6Addresses']!r}"
    )
    stop = time.monotonic() + 60
    while True:
        shown = _addresses_on(ec2, eni_id)
        if shown == [wanted]:
            break
        if time.monotonic() > stop:
            raise AssertionError(f"interface shows {shown!r}, not [{wanted!r}]")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
