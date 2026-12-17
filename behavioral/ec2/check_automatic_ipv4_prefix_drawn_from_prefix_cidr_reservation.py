"""automatic-ipv4-prefix-drawn-from-prefix-cidr-reservation."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automatic-ipv4-prefix-drawn-from-prefix-cidr-reservation"
GROUP = "subnet-cidr-reservation"
SERVICES = ["ec2"]

_VPC_CIDR = "10.84.0.0/16"
_SUBNET_CIDR = "10.84.6.0/24"
_PREFIX_RES = "10.84.6.128/28"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_spec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


def _until(read, ok, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until ``ok`` holds for its value; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An IPv4 prefix assigned by count to an interface is the subnet's prefix reservation, and the
    interface lists it; unassigning it leaves the interface with no prefix.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/subnet-cidr-reservation.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ec2-pfxres-")

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _until(lambda: ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]["State"],
           lambda s: s == "available", "the VPC reaching available")

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reported no available Availability Zone"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
                                  TagSpecifications=_tag_spec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    res_id = ec2.create_subnet_cidr_reservation(
        SubnetId=subnet_id, Cidr=_PREFIX_RES, ReservationType="prefix",
        TagSpecifications=_tag_spec("subnet-cidr-reservation", name),
    )["SubnetCidrReservation"]["SubnetCidrReservationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet_cidr_reservation(SubnetCidrReservationId=res_id),
                             "InvalidSubnetCidrReservationID.NotFound"))
    assert res_id.startswith("scr-"), f"reservation id {res_id!r} lacks the scr- prefix"

    eni = ec2.create_network_interface(
        SubnetId=subnet_id, Description=name, TagSpecifications=_tag_spec("network-interface", name),
    )["NetworkInterface"]
    eni_id = eni["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
                             "InvalidNetworkInterfaceID.NotFound"))
    assert eni_id.startswith("eni-"), f"interface id {eni_id!r} lacks the eni- prefix"

    assigned = ec2.assign_private_ip_addresses(NetworkInterfaceId=eni_id, Ipv4PrefixCount=1)
    got = [p["Ipv4Prefix"] for p in assigned["AssignedIpv4Prefixes"]]
    assert got == [_PREFIX_RES], f"the automatically assigned prefix was {got!r}, expected [{_PREFIX_RES!r}]"

    def prefixes():
        row = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
        return [p["Ipv4Prefix"] for p in row.get("Ipv4Prefixes", [])]

    _until(prefixes, lambda p: p == [_PREFIX_RES], "the interface listing the reserved prefix")

    ec2.unassign_private_ip_addresses(NetworkInterfaceId=eni_id, Ipv4Prefixes=[_PREFIX_RES])
    _until(prefixes, lambda p: p == [], "the interface listing no prefix after the unassign")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
