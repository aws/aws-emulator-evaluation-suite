"""regional-nat-gateway-subnet-id-rejected-vpc-only-create-reaches-available-then-deleted."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "regional-nat-gateway-subnet-id-rejected-vpc-only-create-reaches-available-then-deleted"
GROUP = "nat-gateway"
SERVICES = ["ec2"]

_NAT_ID = re.compile(r"^nat-[0-9a-f]{17}$")
_RTB_ID = re.compile(r"^rtb-[0-9a-f]{17}$")
_VPC_ID = re.compile(r"^vpc-[0-9a-f]{17}$")
_SUBNET_ID = re.compile(r"^subnet-[0-9a-f]{17}$")
_IGW_ID = re.compile(r"^igw-[0-9a-f]{17}$")
_SUBNET_REFUSAL = (
    "MissingParameter",
    "SubnetId is not supported for a NAT gateway with availability mode regional.",
)


def _tag_spec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _budget_s(ctx, floor: float, cap: float) -> float:
    """A wait bound that fits the time the runner leaves, never below ``floor``."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(floor, min(cap, left - 30.0))


def _nat(ec2, nat_id: str):
    """The gateway as DescribeNatGateways reports it, or None once it is not found."""
    try:
        gws = ec2.describe_nat_gateways(NatGatewayIds=[nat_id])["NatGateways"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NatGatewayNotFound":
            return None
        raise
    return gws[0] if gws else None


def _wait_available(ec2, nat_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        gw = _nat(ec2, nat_id)
        state = gw["State"] if gw else None
        if state == "available":
            return gw
        assert state == "pending", (
            f"while waiting for 'available' the gateway read {state!r}: "
            f"{(gw or {}).get('FailureCode')!r} {(gw or {}).get('FailureMessage')!r}"
        )
        if time.monotonic() > deadline:
            raise AssertionError(f"gateway still {state!r} after {budget_s:.0f}s")
        time.sleep(2)


def _wait_deleted(ec2, nat_id: str, budget_s: float):
    """Poll until the gateway reads deleted or is not found; return the last read (or None)."""
    deadline = time.monotonic() + budget_s
    while True:
        gw = _nat(ec2, nat_id)
        if gw is None or gw["State"] == "deleted":
            return gw
        if time.monotonic() > deadline:
            raise AssertionError(f"gateway still {gw['State']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_nat(ctx, ec2, nat_id: str, held: dict) -> None:
    """Wait out pending, delete the gateway, and wait until it reads deleted or not found."""
    deadline = time.monotonic() + _budget_s(ctx, 60.0, 840.0)
    while True:
        gw = _nat(ec2, nat_id)
        if gw is None or gw["State"] != "pending":
            break
        if time.monotonic() > deadline:
            held[nat_id] = "still pending"
            raise AssertionError(f"NAT gateway still pending; network left in place: {held!r}")
        time.sleep(2)
    if gw is not None and gw["State"] not in ("deleting", "deleted"):
        try:
            ec2.delete_nat_gateway(NatGatewayId=nat_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NatGatewayNotFound":
                held[nat_id] = f"delete refused with {exc.response['Error']['Code']}"
                raise
    try:
        _wait_deleted(ec2, nat_id, max(10.0, deadline - time.monotonic()))
    except AssertionError:
        held[nat_id] = "still deleting"
        raise
    held.pop(nat_id, None)


def _net_teardown(held: dict, undo, *not_found: str):
    """A network delete that refuses to run while a gateway placed in the network remains."""

    def run_undo() -> None:
        if held:
            raise AssertionError(f"network left in place, NAT gateway(s) remain: {held!r}")
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _detach_and_delete_igw(ec2, igw_id: str, vpc_id: str) -> None:
    try:
        ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "Gateway.NotAttached":
            raise
    ec2.delete_internet_gateway(InternetGatewayId=igw_id)


def _first_zone(ec2) -> str:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reports no available Availability Zone"
    return zones[0]


def _live_nats_in_vpc(ec2, vpc_id: str) -> list:
    found = []
    for page in ec2.get_paginator("describe_nat_gateways").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    ):
        found.extend(g["NatGatewayId"] for g in page["NatGateways"] if g["State"] != "deleted")
    return found


def _wait_default_route(ec2, rtb_id: str, igw_id: str, budget_s: float) -> dict:
    """Poll the gateway's route table until its default route targets the internet gateway."""
    deadline = time.monotonic() + budget_s
    while True:
        tables = ec2.describe_route_tables(RouteTableIds=[rtb_id])["RouteTables"]
        table = tables[0] if tables else {}
        routes = {r.get("DestinationCidrBlock"): r.get("GatewayId") for r in table.get("Routes", [])}
        if routes.get("0.0.0.0/0") == igw_id:
            return table
        if time.monotonic() > deadline:
            raise AssertionError(
                f"route table's default route never targeted the internet gateway: {routes!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A regional NAT gateway refuses a SubnetId; from a VpcId alone it reaches available with its
    own route table to the VPC's internet gateway, then deletes to deleted.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/nat-gateways-regional.html
    """
    ec2 = ctx.client("ec2")
    held: dict = {}
    name = ctx.unique_name("sim2real-rnat-")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/16", TagSpecifications=_tag_spec("vpc", name)
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_net_teardown(held, lambda: ec2.delete_vpc(VpcId=vpc_id),
                                 "InvalidVpcID.NotFound"))
    assert _VPC_ID.match(vpc_id), f"VpcId {vpc_id!r} does not match vpc-<17 hex>"

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=_tag_spec("internet-gateway", name)
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_net_teardown(held, lambda: _detach_and_delete_igw(ec2, igw_id, vpc_id),
                                 "InvalidInternetGatewayID.NotFound"))
    assert _IGW_ID.match(igw_id), f"InternetGatewayId {igw_id!r} does not match igw-<17 hex>"
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.61.1.0/24", AvailabilityZone=_first_zone(ec2),
        TagSpecifications=_tag_spec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_net_teardown(held, lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                 "InvalidSubnetID.NotFound"))
    assert _SUBNET_ID.match(subnet_id), f"SubnetId {subnet_id!r} does not match subnet-<17 hex>"

    def _create_with_subnet():
        out = ec2.create_nat_gateway(
            VpcId=vpc_id, SubnetId=subnet_id, AvailabilityMode="regional",
            ConnectivityType="public", TagSpecifications=_tag_spec("natgateway", name),
        )
        stray = out["NatGateway"]["NatGatewayId"]
        held[stray] = "created"
        ctx.on_cleanup(lambda nid=stray: _delete_nat(ctx, ec2, nid, held))
        return out

    got = _refusal(_create_with_subnet)
    assert got == _SUBNET_REFUSAL, f"regional mode with a SubnetId answered {got!r}"
    stray = _live_nats_in_vpc(ec2, vpc_id)
    assert stray == [], f"the refused create left {len(stray)} NAT gateway(s) in the VPC"

    # The legal neighbour: the same request without SubnetId.
    created = ec2.create_nat_gateway(
        VpcId=vpc_id, AvailabilityMode="regional", ConnectivityType="public",
        TagSpecifications=_tag_spec("natgateway", name),
    )["NatGateway"]
    nat_id = created["NatGatewayId"]
    held[nat_id] = "created"
    ctx.on_cleanup(lambda nid=nat_id: _delete_nat(ctx, ec2, nid, held))
    assert _NAT_ID.match(nat_id), f"NatGatewayId {nat_id!r} does not match nat-<17 hex>"
    assert created["State"] in ("pending", "available"), f"create returned {created['State']!r}"
    assert created.get("AvailabilityMode") == "regional", (
        f"create returned AvailabilityMode {created.get('AvailabilityMode')!r}, wanted 'regional'"
    )
    assert created.get("VpcId") == vpc_id, "create returned a VpcId other than the one sent"
    assert created.get("ConnectivityType") == "public", (
        f"create returned ConnectivityType {created.get('ConnectivityType')!r}, wanted 'public'"
    )
    assert created.get("SubnetId") is None, "a regional gateway was returned with a SubnetId"
    # Without AvailabilityZoneAddresses the gateway manages its zones and addresses itself.
    assert created.get("AutoProvisionZones") == "enabled", (
        f"create returned AutoProvisionZones {created.get('AutoProvisionZones')!r}"
    )

    gw = _wait_available(ec2, nat_id, _budget_s(ctx, 120.0, 900.0))
    assert gw.get("AvailabilityMode") == "regional", (
        f"described AvailabilityMode {gw.get('AvailabilityMode')!r}, wanted 'regional'"
    )
    assert gw.get("VpcId") == vpc_id, "described VpcId is not the gateway's VPC"
    assert gw.get("SubnetId") is None, "the available regional gateway reads with a SubnetId"
    rtb_id = gw.get("RouteTableId") or ""
    assert _RTB_ID.match(rtb_id), f"RouteTableId {rtb_id!r} does not match rtb-<17 hex>"

    table = _wait_default_route(ec2, rtb_id, igw_id, _budget_s(ctx, 30.0, 120.0))
    assert table.get("VpcId") == vpc_id, "the gateway's route table belongs to another VPC"
    edge = [a.get("GatewayId") for a in table.get("Associations", [])]
    assert edge == [nat_id], (
        f"the gateway's route table is associated with {len(edge)} gateway(s), "
        f"wanted exactly the NAT gateway (match {[g == nat_id for g in edge]!r})"
    )

    deleted = ec2.delete_nat_gateway(NatGatewayId=nat_id)
    assert deleted.get("NatGatewayId") == nat_id, "DeleteNatGateway echoed a different id"
    after = _nat(ec2, nat_id)
    assert after is None or after["State"] in ("deleting", "deleted"), (
        f"right after the delete the gateway read {after and after['State']!r}"
    )
    final = _wait_deleted(ec2, nat_id, _budget_s(ctx, 120.0, 600.0))
    held.pop(nat_id, None)
    assert final is None or final.get("AvailabilityMode") == "regional", (
        f"the deleted gateway reads AvailabilityMode {final.get('AvailabilityMode')!r}"
    )
    left = _live_nats_in_vpc(ec2, vpc_id)
    assert left == [], f"{len(left)} NAT gateway(s) still live in the VPC after the delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
