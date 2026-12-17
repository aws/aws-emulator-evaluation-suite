"""assign-ipv6-prefix-delegation-assigns-slash80-prefixes-inside-the-subnet."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assign-ipv6-prefix-delegation-assigns-slash80-prefixes-inside-the-subnet"
GROUP = "network-interface-ipv6"
SERVICES = ["ec2"]


def _remove(fn, *absent_codes):
    """A cleanup step; it returns quietly only when the resource is already gone."""

    def step():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return step


def _mark(kind, label):
    return [{"ResourceType": kind,
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]}]


def _ipv6_of(ec2, vpc_id, budget_s=120.0):
    end = time.monotonic() + budget_s
    while True:
        rows = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0].get("Ipv6CidrBlockAssociationSet", [])
        done = [r["Ipv6CidrBlock"] for r in rows if r["Ipv6CidrBlockState"]["State"] == "associated"]
        if done:
            return ipaddress.IPv6Network(done[0])
        if time.monotonic() > end:
            raise AssertionError(f"the VPC IPv6 block stayed unassociated: {rows!r}")
        time.sleep(2)


def _prefixes(ec2, eni_id):
    nic = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
    return sorted(p["Ipv6Prefix"] for p in nic.get("Ipv6Prefixes", [])), nic.get("Ipv6Addresses", [])


def _until_prefixes(ec2, eni_id, expected, budget_s=60.0):
    end = time.monotonic() + budget_s
    while True:
        seen, addresses = _prefixes(ec2, eni_id)
        if seen == expected:
            return addresses
        if time.monotonic() > end:
            raise AssertionError(f"interface prefixes {seen!r}, expected {expected!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A prefix count delegates a /80 from the subnet's /64 to the interface, and a named /80 is then
    added beside it; each answer lists only its own new prefix and no individual address.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ipv6-pd-")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "no available availability zone was reported"

    vpc_id = ec2.create_vpc(CidrBlock="10.91.0.0/16", AmazonProvidedIpv6CidrBlock=True,
                            TagSpecifications=_mark("vpc", label))["Vpc"]["VpcId"]
    ctx.on_cleanup(_remove(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    sixty_four = list(_ipv6_of(ec2, vpc_id).subnets(new_prefix=64))[3]

    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.91.3.0/24",
                                  Ipv6CidrBlock=str(sixty_four), AvailabilityZone=zones[0],
                                  TagSpecifications=_mark("subnet", label))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_remove(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id, Description=label,
        TagSpecifications=_mark("network-interface", label))["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_remove(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
                           "InvalidNetworkInterfaceID.NotFound"))
    assert eni_id.startswith("eni-"), f"interface id {eni_id!r} is not of the eni- form"

    first = ec2.assign_ipv6_addresses(NetworkInterfaceId=eni_id, Ipv6PrefixCount=1)
    delegated = first.get("AssignedIpv6Prefixes", [])
    assert len(delegated) == 1, f"a prefix count of 1 returned prefixes {delegated!r}"
    auto = ipaddress.IPv6Network(delegated[0])
    assert auto.prefixlen == 80 and auto.subnet_of(sixty_four), (
        f"delegated prefix {auto} is not a /80 inside the subnet {sixty_four}"
    )
    assert first.get("AssignedIpv6Addresses", []) == [], (
        f"prefix delegation also reported addresses {first['AssignedIpv6Addresses']!r}"
    )
    _until_prefixes(ec2, eni_id, [str(auto)])

    # The top /80 holds the subnet's reserved last address, so name the one just below it.
    named = list(sixty_four.subnets(new_prefix=80))[-2]
    if named == auto:
        named = list(sixty_four.subnets(new_prefix=80))[-3]
    second = ec2.assign_ipv6_addresses(NetworkInterfaceId=eni_id, Ipv6Prefixes=[str(named)])
    assert second.get("AssignedIpv6Prefixes", []) == [str(named)], (
        f"assigning {named} reported {second.get('AssignedIpv6Prefixes')!r}, not only the new prefix"
    )
    assert second.get("AssignedIpv6Addresses", []) == [], (
        f"assigning {named} reported addresses {second['AssignedIpv6Addresses']!r}, expected none"
    )
    addresses = _until_prefixes(ec2, eni_id, sorted([str(auto), str(named)]))
    assert addresses == [], f"the interface gained individual IPv6 addresses {addresses!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
