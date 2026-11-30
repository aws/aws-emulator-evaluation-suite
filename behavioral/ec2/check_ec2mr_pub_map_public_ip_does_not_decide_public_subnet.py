"""ec2mr-pub-map-public-ip-does-not-decide-public-subnet."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-pub-map-public-ip-does-not-decide-public-subnet"
GROUP = "route-table-association-branches"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """`MapPublicIpOnLaunch` is orthogonal to "public subnet"; only the route table decides.

    Crosses the two in one VPC: a flag-False subnet routed to an internet gateway IS public, and a
    flag-True subnet with no default route is NOT — the derivation must ignore the attribute in both.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ec2mr-")

    vpc = ec2.create_vpc(CidrBlock="10.195.0.0/16",
                         TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_vpc(ctx, vpc))
    _poll_until(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"],
                lambda s: s == "available", description=f"vpc {vpc} available")

    igw = ec2.create_internet_gateway(
        TagSpecifications=_tags("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _drop_igw(ctx, igw, vpc))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)

    az = _usable_az(ec2)
    # routed: has the default route; unrouted: does not. One VPC only, to stay within the account's
    # unraised VPC quota.
    routed_rt = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=_tags("route-table", name + "-routed"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _drop_rt(ctx, routed_rt))
    ec2.create_route(RouteTableId=routed_rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    unrouted_rt = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=_tags("route-table", name + "-unrouted"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _drop_rt(ctx, unrouted_rt))

    # The crossed pair: the flag is set OPPOSITE to the routing in both cases.
    routed_flag_off = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.195.1.0/24", AvailabilityZone=az,
        TagSpecifications=_tags("subnet", name + "-routed-flagoff"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_subnet(ctx, routed_flag_off))
    unrouted_flag_on = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.195.2.0/24", AvailabilityZone=az,
        TagSpecifications=_tags("subnet", name + "-unrouted-flagon"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_subnet(ctx, unrouted_flag_on))
    ec2.associate_route_table(RouteTableId=routed_rt, SubnetId=routed_flag_off)
    ec2.associate_route_table(RouteTableId=unrouted_rt, SubnetId=unrouted_flag_on)
    ec2.modify_subnet_attribute(SubnetId=unrouted_flag_on, MapPublicIpOnLaunch={"Value": True})

    # A new subnet defaults MapPublicIpOnLaunch to False, and the default is APPLIED not absent.
    flags = {s["SubnetId"]: s["MapPublicIpOnLaunch"] for s in ec2.describe_subnets(
        SubnetIds=[routed_flag_off, unrouted_flag_on])["Subnets"]}
    assert flags == {routed_flag_off: False, unrouted_flag_on: True}, (
        f"the crossed attribute pair did not take: expected "
        f"{{{routed_flag_off!r}: False, {unrouted_flag_on!r}: True}}, got {flags!r}"
    )

    public = _public_subnets(ec2)
    assert routed_flag_off in public, (
        f"subnet {routed_flag_off!r} has MapPublicIpOnLaunch=False and a 0.0.0.0/0 route to {igw!r}, "
        f"so it IS public; the derivation returned {sorted(public & {routed_flag_off, unrouted_flag_on})!r}"
    )
    assert unrouted_flag_on not in public, (
        f"subnet {unrouted_flag_on!r} has MapPublicIpOnLaunch=True but its route table {unrouted_rt!r} "
        f"has no 0.0.0.0/0 route, so it is NOT public; the derivation included it — the predicate is "
        f"being taken from the subnet attribute instead of from the route table"
    )
    # And the flag is not merely ignored by accident: assert the two subnets differ ONLY in routing
    # from the derivation's point of view, by re-deriving from the tables alone.
    routed_pub = _is_public(_table(ec2, routed_rt))
    unrouted_pub = _is_public(_table(ec2, unrouted_rt))
    assert (routed_pub, unrouted_pub) == (True, False), (
        f"the route-table predicate itself reports routed={routed_pub!r} unrouted={unrouted_pub!r}, "
        f"expected (True, False)"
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


def _table(ec2, rtb: str) -> dict:
    tables = ec2.describe_route_tables(RouteTableIds=[rtb])["RouteTables"]
    assert len(tables) == 1, f"describe_route_tables({rtb!r}) returned {len(tables)} tables"
    return tables[0]


def _is_public(table: dict) -> bool:
    return any(r.get("DestinationCidrBlock") == "0.0.0.0/0"
               and str(r.get("GatewayId", "")).startswith("igw-")
               for r in table.get("Routes") or [])


def _public_subnets(ec2) -> set[str]:
    """The reference derivation over live state, paginated."""
    assert ec2.can_paginate("describe_route_tables"), "describe_route_tables reports no paginator"
    explicit: set[str] = set()
    public: set[str] = set()
    main_public: dict[str, bool] = {}
    for page in ec2.get_paginator("describe_route_tables").paginate():
        for t in page["RouteTables"]:
            pub = _is_public(t)
            for a in t.get("Associations") or []:
                if a.get("Main"):
                    main_public[t["VpcId"]] = pub
                elif a.get("SubnetId"):
                    explicit.add(a["SubnetId"])
                    if pub:
                        public.add(a["SubnetId"])
    # Only a VPC whose main table is public holds an implicitly public subnet.
    mains = sorted(v for v, pub in main_public.items() if pub)
    pages = ec2.get_paginator("describe_subnets").paginate(
        Filters=[{"Name": "vpc-id", "Values": mains}]) if mains else []
    for page in pages:
        for s in page["Subnets"]:
            if s["SubnetId"] not in explicit and main_public.get(s["VpcId"]):
                public.add(s["SubnetId"])
    return public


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


def _drop_rt(ctx, rtb: str) -> None:
    ec2 = ctx.client("ec2")
    try:
        for t in ec2.describe_route_tables(RouteTableIds=[rtb])["RouteTables"]:
            for a in t.get("Associations") or []:
                if not a.get("Main"):
                    try:
                        ec2.disassociate_route_table(AssociationId=a["RouteTableAssociationId"])
                    except ClientError as exc:
                        if exc.response["Error"]["Code"] != "InvalidAssociationID.NotFound":
                            raise
        ec2.delete_route_table(RouteTableId=rtb)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidRouteTableID.NotFound":
            raise


def _drop_subnet(ctx, subnet: str) -> None:
    try:
        ctx.client("ec2").delete_subnet(SubnetId=subnet)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
            raise


def _drop_igw(ctx, igw: str, vpc: str) -> None:
    ec2 = ctx.client("ec2")
    try:
        ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in (
                "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound", "InvalidVpcID.NotFound"):
            raise
    try:
        ec2.delete_internet_gateway(InternetGatewayId=igw)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInternetGatewayID.NotFound":
            raise


def _drop_vpc(ctx, vpc: str) -> None:
    try:
        ctx.client("ec2").delete_vpc(VpcId=vpc)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
