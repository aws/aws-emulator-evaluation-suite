"""assign-private-ip-addresses-with-address-and-count-rejected-assigns-nothing."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assign-private-ip-addresses-with-address-and-count-rejected-assigns-nothing"
GROUP = "secondary-private-ip"
SERVICES = ["ec2"]

_VPC_CIDR = "10.73.0.0/16"
_SUBNET_CIDR = "10.73.4.0/24"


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


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _held(ec2, eni_id):
    eni = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
    return {a["PrivateIpAddress"] for a in eni["PrivateIpAddresses"]}


def _until_held(ec2, eni_id, want, deadline_s=60.0):
    """Poll the interface's address set until it equals ``want``; the last read on timeout."""
    end = time.monotonic() + deadline_s
    while True:
        got = _held(ec2, eni_id)
        if got == want or time.monotonic() > end:
            return got
        time.sleep(2)


def _usable_zone(ec2):
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the region lists no available availability zone"
    return zones[0]


def _tagspec(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssignPrivateIpAddresses refuses explicit addresses together with an address count, and a
    list with one address already taken, assigning none of the listed addresses either time.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AssignPrivateIpAddresses.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-apip-")
    hosts = list(ipaddress.ip_network(_SUBNET_CIDR).hosts())
    primary, other_primary, wanted, spare = (str(hosts[i]) for i in (20, 21, 40, 41))

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR,
                            TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"VPC id {vpc_id!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=_SUBNET_CIDR,
                                  AvailabilityZone=_usable_zone(ec2),
                                  TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    assert subnet_id.startswith("subnet-"), f"subnet id {subnet_id!r}"

    eni_ids = []
    for address in (primary, other_primary):
        eni_id = ec2.create_network_interface(
            SubnetId=subnet_id, PrivateIpAddress=address, Description=name,
            TagSpecifications=_tagspec("network-interface", name),
        )["NetworkInterface"]["NetworkInterfaceId"]
        ctx.on_cleanup(_teardown(lambda e=eni_id: ec2.delete_network_interface(
            NetworkInterfaceId=e), "InvalidNetworkInterfaceID.NotFound"))
        assert eni_id.startswith("eni-"), f"interface id {eni_id!r}"
        eni_ids.append(eni_id)
    assert eni_ids[0] != eni_ids[1], "both creates answered the same interface id"
    eni_id = eni_ids[0]
    assert _held(ec2, eni_id) == {primary}, "the new interface does not hold only its primary"

    # Break one: an explicit address and a count in the same request.
    got = _refusal(lambda: ec2.assign_private_ip_addresses(
        NetworkInterfaceId=eni_id, PrivateIpAddresses=[wanted], SecondaryPrivateIpAddressCount=1))
    assert got == ("InvalidParameterCombination",
                   "You may specify one and only one of privateIpAddressSet or "
                   "secondaryPrivateIpAddressCount or ipv4Prefixes or ipv4PrefixCount, "
                   "but not more than one of them."), f"address plus count answered {got!r}"
    after = _held(ec2, eni_id)
    assert after == {primary}, f"the refused request left the interface holding {sorted(after)!r}"

    # Break one: a list whose second address is another interface's primary.
    got = _refusal(lambda: ec2.assign_private_ip_addresses(
        NetworkInterfaceId=eni_id, PrivateIpAddresses=[wanted, other_primary]))
    assert got == ("InvalidParameterValue",
                   f"[{other_primary}] assigned, but move is not allowed."), (
        f"a list holding a taken address answered {got!r}"
    )
    after = _held(ec2, eni_id)
    assert after == {primary}, (
        f"the refused list still assigned {sorted(after - {primary})!r} to the interface"
    )
    assert _held(ec2, eni_ids[1]) == {other_primary}, "the other interface lost its primary"

    # Controls: the explicit list alone, then a count alone, each assign.
    done = ec2.assign_private_ip_addresses(NetworkInterfaceId=eni_id,
                                           PrivateIpAddresses=[wanted, spare])
    echoed = {a["PrivateIpAddress"] for a in done["AssignedPrivateIpAddresses"]}
    assert echoed == {wanted, spare}, f"the explicit list assigned {sorted(echoed)!r}"
    counted = ec2.assign_private_ip_addresses(NetworkInterfaceId=eni_id,
                                              SecondaryPrivateIpAddressCount=1)
    extra = {a["PrivateIpAddress"] for a in counted["AssignedPrivateIpAddresses"]}
    assert len(extra) == 1 and not extra & {primary, other_primary, wanted, spare}, (
        f"the count of one assigned {sorted(extra)!r}"
    )
    assert ipaddress.ip_address(next(iter(extra))) in ipaddress.ip_network(_SUBNET_CIDR), (
        f"the counted address {sorted(extra)!r} is outside the subnet {_SUBNET_CIDR}"
    )
    final = _until_held(ec2, eni_id, {primary, wanted, spare} | extra)
    assert final == {primary, wanted, spare} | extra, (
        f"the interface finally holds {sorted(final)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
