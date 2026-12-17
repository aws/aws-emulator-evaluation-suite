"""subnet-cidr-reservation-overlapping-reservation-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subnet-cidr-reservation-overlapping-reservation-rejected"
GROUP = "subnet-cidr-reservation"
SERVICES = ["ec2"]

_VPC_CIDR = "10.82.0.0/16"
_SUBNET_CIDR = "10.82.8.0/24"
_HELD = "10.82.8.64/27"
_INSIDE_HELD = "10.82.8.80/28"
_ADJACENT = "10.82.8.96/28"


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


def _reserve(ec2, ctx, subnet_id: str, cidr: str, name: str) -> str:
    row = ec2.create_subnet_cidr_reservation(
        SubnetId=subnet_id, Cidr=cidr, ReservationType="explicit",
        TagSpecifications=_tag_spec("subnet-cidr-reservation", name),
    )["SubnetCidrReservation"]
    rid = row["SubnetCidrReservationId"]
    ctx.on_cleanup(_teardown(lambda r=rid: ec2.delete_subnet_cidr_reservation(SubnetCidrReservationId=r),
                             "InvalidSubnetCidrReservationID.NotFound"))
    assert rid.startswith("scr-"), f"reservation id {rid!r} lacks the scr- prefix"
    assert row["Cidr"] == cidr, f"reservation for {cidr} came back as {row['Cidr']!r}"
    return rid


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A reservation whose range lies inside an existing reservation of the same subnet is refused,
    while the adjacent range is accepted; the subnet then lists only the two accepted ranges.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/subnet-cidr-reservation.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ec2-ovres-")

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

    _reserve(ec2, ctx, subnet_id, _HELD, f"{name}-held")

    code, message = _refusal(lambda: ec2.create_subnet_cidr_reservation(
        SubnetId=subnet_id, Cidr=_INSIDE_HELD, ReservationType="explicit",
        TagSpecifications=_tag_spec("subnet-cidr-reservation", f"{name}-inside")))
    assert (code, message) == (
        "InvalidParameterValue",
        f"Reservation CIDR {_INSIDE_HELD} has overlap with existing reserved CIDR block",
    ), f"reserving {_INSIDE_HELD} inside {_HELD} gave {(code, message)!r}"

    _reserve(ec2, ctx, subnet_id, _ADJACENT, f"{name}-adjacent")

    rows = _until(
        lambda: ec2.get_subnet_cidr_reservations(SubnetId=subnet_id)["SubnetIpv4CidrReservations"],
        lambda r: len(r) == 2, "the subnet listing both accepted reservations")
    assert sorted(r["Cidr"] for r in rows) == sorted([_HELD, _ADJACENT]), (
        f"the subnet lists reservations {sorted(r['Cidr'] for r in rows)!r}, "
        f"expected exactly {sorted([_HELD, _ADJACENT])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
