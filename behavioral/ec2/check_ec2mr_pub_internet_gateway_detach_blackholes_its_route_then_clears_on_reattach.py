"""ec2mr-pub-internet-gateway-detach-blackholes-its-route-then-clears-on-reattach."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-pub-internet-gateway-detach-blackholes-its-route-then-clears-on-reattach"
GROUP = "public-subnet-route-staleness"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A route naming an internet gateway survives the gateway's detachment: it keeps the same
    gateway id but flips to State blackhole, then flips back to active on reattach. A gateway-id-only
    public-subnet derivation never notices; only one that also reads State does.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ec2mr-")

    vpc = ec2.create_vpc(CidrBlock="10.192.0.0/16",
                         TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_vpc(ec2, vpc))
    _poll_until(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"],
                lambda s: s == "available", description=f"vpc {vpc} available")

    igw = ec2.create_internet_gateway(
        TagSpecifications=_tags("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _drop_igw(ec2, igw, vpc))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    attached = _igw(ec2, igw)["Attachments"]
    assert [a["VpcId"] for a in attached] == [vpc], (
        f"gateway {igw!r} should be attached to exactly {vpc!r}, its attachments are {attached!r}"
    )

    az = _usable_az(ec2)
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.192.1.0/24", AvailabilityZone=az,
                               TagSpecifications=_tags("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_subnet(ec2, subnet))

    rt = ec2.create_route_table(VpcId=vpc, TagSpecifications=_tags("route-table", name))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _drop_route_table(ec2, rt))
    ec2.associate_route_table(RouteTableId=rt, SubnetId=subnet)
    ec2.create_route(RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)

    # --- the positive control: the route is active while the gateway is attached ------------- #
    live = _route(ec2, rt)
    assert live["State"] == "active", (
        f"route 0.0.0.0/0 -> {igw!r} must start active while the gateway is attached: {live!r}"
    )
    assert live.get("GatewayId") == igw, f"route must name {igw!r}: {live!r}"
    assert _is_public_by_gateway_id(live) and _is_public_state_aware(live), (
        f"subnet {subnet!r} must derive as public through its attached gateway: {live!r}"
    )

    # --- break exactly one thing: detach the gateway the route still names -------------------- #
    ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    dead = _poll_until(lambda: _route(ec2, rt), lambda r: r["State"] == "blackhole",
                        description=f"route 0.0.0.0/0 in {rt} becoming blackhole")
    assert dead["State"] == "blackhole", (
        f"detaching {igw!r} must leave its route blackholed, not remove it: {dead!r}"
    )
    assert dead.get("GatewayId") == igw, (
        f"the blackholed route must still NAME the detached gateway {igw!r} -- a route that "
        f"silently lost its target id is a different and weaker contract: {dead!r}"
    )
    assert _is_public_by_gateway_id(dead), (
        f"a gateway-id-only derivation reads the same GatewayId {igw!r} the live route carried, so "
        f"it must still call {subnet!r} public while the route is blackholed: {dead!r}"
    )
    assert not _is_public_state_aware(dead), (
        f"a derivation that also reads State must stop calling {subnet!r} public once its only "
        f"route to the internet is blackholed: {dead!r}"
    )

    # --- restore: reattach, and the identical read reports active again ----------------------- #
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    revived = _poll_until(lambda: _route(ec2, rt), lambda r: r["State"] == "active",
                           description=f"route 0.0.0.0/0 in {rt} becoming active again")
    assert revived.get("GatewayId") == igw, (
        f"the revived route must still name {igw!r}: {revived!r}"
    )
    assert _is_public_by_gateway_id(revived) and _is_public_state_aware(revived), (
        f"subnet {subnet!r} must derive as public again once the gateway is reattached: {revived!r}"
    )


# ===== helpers =====
def _poll_until(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _tags(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "ec2-multiregion"}]}]


def _igw(ec2, igw: str) -> dict:
    """Paginated describe, then the one gateway. The account is shared."""
    found = [g for page in ec2.get_paginator("describe_internet_gateways").paginate(
        InternetGatewayIds=[igw]) for g in page["InternetGateways"]]
    assert len(found) == 1, f"describe_internet_gateways({igw!r}) returned {len(found)} gateways"
    return found[0]


def _route(ec2, rt: str) -> dict:
    routes = ec2.describe_route_tables(RouteTableIds=[rt])["RouteTables"][0]["Routes"]
    matches = [r for r in routes if r.get("DestinationCidrBlock") == "0.0.0.0/0"]
    assert len(matches) == 1, f"expected exactly one 0.0.0.0/0 route in {rt!r}: {routes!r}"
    return matches[0]


def _is_public_by_gateway_id(route: dict) -> bool:
    """A derivation that reads only GatewayId -- it cannot see State, so it cannot see blackhole."""
    return str(route.get("GatewayId", "")).startswith("igw-")


def _is_public_state_aware(route: dict) -> bool:
    return _is_public_by_gateway_id(route) and route.get("State") == "active"


def _usable_az(ec2, instance_type: str = "t3.micro") -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, (
        f"no available AZ in {ec2.meta.region_name!r} offers {instance_type!r}; offerings were "
        f"{sorted(offered)!r}"
    )
    return usable[0]


def _drop_subnet(ec2, subnet: str) -> None:
    try:
        ec2.delete_subnet(SubnetId=subnet)
    except Exception as exc:  # noqa: BLE001 - only the subnet's own not-found is clean
        if "InvalidSubnetID.NotFound" not in str(exc):
            raise


def _drop_route_table(ec2, rt: str) -> None:
    try:
        for table in ec2.describe_route_tables(RouteTableIds=[rt])["RouteTables"]:
            for assoc in table.get("Associations") or []:
                if not assoc.get("Main"):
                    ec2.disassociate_route_table(AssociationId=assoc["RouteTableAssociationId"])
        ec2.delete_route_table(RouteTableId=rt)
    except Exception as exc:  # noqa: BLE001 - only the route table's own not-found is clean
        if "InvalidRouteTableID.NotFound" not in str(exc):
            raise


def _drop_igw(ec2, igw: str, vpc: str) -> None:
    try:
        ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    except Exception as exc:  # noqa: BLE001 - the happy path may have already detached it
        if "Gateway.NotAttached" not in str(exc) and "InvalidInternetGatewayID.NotFound" not in str(exc) \
                and "InvalidVpcID.NotFound" not in str(exc):
            raise
    try:
        ec2.delete_internet_gateway(InternetGatewayId=igw)
    except Exception as exc:  # noqa: BLE001 - only the gateway's own not-found is clean
        if "InvalidInternetGatewayID.NotFound" not in str(exc):
            raise


def _drop_vpc(ec2, vpc: str) -> None:
    try:
        ec2.delete_vpc(VpcId=vpc)
    except Exception as exc:  # noqa: BLE001 - only the vpc's own not-found is clean
        if "InvalidVpcID.NotFound" not in str(exc):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
