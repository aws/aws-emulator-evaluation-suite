"""explicit-cidr-reservation-exhausted-remainder-auto-assign-rejected."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "explicit-cidr-reservation-exhausted-remainder-auto-assign-rejected"
GROUP = "subnet-cidr-reservation"
SERVICES = ["ec2"]

_VPC_CIDR = "10.81.0.0/16"
_SUBNET_CIDR = "10.81.5.0/28"
_RESERVED = "10.81.5.8/29"
_MANUAL_IP = "10.81.5.9"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _tag_spec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]}]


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


def _interface(ec2, ctx, subnet_id: str, name: str, ip: str | None = None) -> dict:
    kwargs = {"SubnetId": subnet_id, "Description": name,
              "TagSpecifications": _tag_spec("network-interface", name)}
    if ip is not None:
        kwargs["PrivateIpAddress"] = ip
    eni = ec2.create_network_interface(**kwargs)["NetworkInterface"]
    eni_id = eni["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda e=eni_id: ec2.delete_network_interface(NetworkInterfaceId=e),
                             "InvalidNetworkInterfaceID.NotFound"))
    assert eni_id.startswith("eni-"), f"interface id {eni_id!r} lacks the eni- prefix"
    return eni


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Automatic assignment never draws from an explicit reservation: once the unreserved addresses
    are used up it is refused with InsufficientFreeAddressesInSubnet, a manual address inside the
    reservation still assigns, and deleting the reservation lets the identical request succeed.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/subnet-cidr-reservation.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ec2-xres-")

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

    res = ec2.create_subnet_cidr_reservation(
        SubnetId=subnet_id, Cidr=_RESERVED, ReservationType="explicit", Description=name,
        TagSpecifications=_tag_spec("subnet-cidr-reservation", name),
    )["SubnetCidrReservation"]
    res_id = res["SubnetCidrReservationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet_cidr_reservation(SubnetCidrReservationId=res_id),
                             "InvalidSubnetCidrReservationID.NotFound"))
    assert res_id.startswith("scr-"), f"reservation id {res_id!r} lacks the scr- prefix"

    subnet = ipaddress.ip_network(_SUBNET_CIDR)
    reserved = ipaddress.ip_network(_RESERVED)
    # The first four addresses and the last one of a subnet are never assignable.
    unreserved = [a for a in list(subnet)[4:-1] if a not in reserved]
    auto_ids, auto_ips = [], set()
    for i in range(len(unreserved)):
        eni = _interface(ec2, ctx, subnet_id, f"{name}-a{i}")
        auto_ids.append(eni["NetworkInterfaceId"])
        auto_ips.add(ipaddress.ip_address(eni["PrivateIpAddress"]))
    assert auto_ips == set(unreserved), (
        f"automatic addresses {sorted(map(str, auto_ips))} are not exactly the unreserved "
        f"{sorted(map(str, unreserved))}"
    )

    code, message = _refusal(lambda: ec2.create_network_interface(
        SubnetId=subnet_id, Description=f"{name}-over",
        TagSpecifications=_tag_spec("network-interface", f"{name}-over")))
    assert (code, message) == (
        "InsufficientFreeAddressesInSubnet",
        "The specified subnet does not have enough free addresses to satisfy the request.",
    ), f"automatic assignment with only reserved addresses free gave {(code, message)!r}"

    def _subnet_enis():
        pages = ec2.get_paginator("describe_network_interfaces").paginate(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])
        return sorted(n["NetworkInterfaceId"] for p in pages for n in p["NetworkInterfaces"])

    _until(_subnet_enis, lambda ids: ids == sorted(auto_ids),
           "the subnet holding only the automatically addressed interfaces after the refusal")

    manual = _interface(ec2, ctx, subnet_id, f"{name}-m", ip=_MANUAL_IP)
    assert manual["PrivateIpAddress"] == _MANUAL_IP, (
        f"a manual address inside the explicit reservation came back as {manual['PrivateIpAddress']!r}"
    )

    ec2.delete_subnet_cidr_reservation(SubnetCidrReservationId=res_id)
    _until(lambda: ec2.get_subnet_cidr_reservations(SubnetId=subnet_id)["SubnetIpv4CidrReservations"],
           lambda rows: rows == [], "the deleted reservation leaving the subnet's reservation list")

    freed = _interface(ec2, ctx, subnet_id, f"{name}-f")
    freed_ip = ipaddress.ip_address(freed["PrivateIpAddress"])
    assert freed_ip in reserved and str(freed_ip) != _MANUAL_IP, (
        f"after the reservation was deleted the automatic address was {freed_ip}, "
        f"expected a free one inside {_RESERVED}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
