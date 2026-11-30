"""ec2mr-pub-route-deletion-makes-subnet-no-longer-public."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-pub-route-deletion-makes-subnet-no-longer-public"
GROUP = "public-subnet-derivation-routes"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Subnet publicness is a live function of the route table, not a cached subnet property.

    Flips the derivation across both association branches as a 0.0.0.0/0-via-igw route is added and
    removed, proving the read tracks each mutation in both directions.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ec2mr-")

    vpc = ec2.create_vpc(CidrBlock="10.189.0.0/16",
                         TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_vpc(ctx, vpc))
    _poll_until(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"],
                lambda s: s == "available", description=f"vpc {vpc} available")

    igw = ec2.create_internet_gateway(
        TagSpecifications=_tags("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _drop_igw(ctx, igw, vpc))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)

    main_rt = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc]},
                 {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
    explicit_rt = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=_tags("route-table", name))["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _drop_rt(ctx, explicit_rt))

    az = _usable_az(ec2)
    implicit_subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.189.1.0/24", AvailabilityZone=az,
        TagSpecifications=_tags("subnet", name + "-implicit"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_subnet(ctx, implicit_subnet))
    explicit_subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.189.2.0/24", AvailabilityZone=az,
        TagSpecifications=_tags("subnet", name + "-explicit"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_subnet(ctx, explicit_subnet))
    ec2.associate_route_table(RouteTableId=explicit_rt, SubnetId=explicit_subnet)

    both = {implicit_subnet, explicit_subnet}

    # --- state 0: neither table has a default route, so neither subnet is public -------------- #
    assert _public_subnets(ec2) & both == set(), (
        f"before any 0.0.0.0/0 route exists, {sorted(_public_subnets(ec2) & both)!r} already derives "
        f"as public"
    )

    # --- state 1: route the MAIN table -> only the implicit subnet becomes public -------------- #
    ec2.create_route(RouteTableId=main_rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    got = _poll_until(lambda: _public_subnets(ec2) & both, lambda p: p == {implicit_subnet},
                      timeout_s=60.0, interval_s=2.0,
                      description=f"only {implicit_subnet} public after routing the main table")
    assert got == {implicit_subnet}, (
        f"after routing the MAIN table the public set over this VPC is {sorted(got)!r}, expected "
        f"exactly [{implicit_subnet!r}] — the explicitly-associated subnet is governed by "
        f"{explicit_rt!r}, which has no default route, so the main table must not reach it"
    )

    # --- state 2: route the EXPLICIT table too -> both are public ----------------------------- #
    ec2.create_route(RouteTableId=explicit_rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    got = _poll_until(lambda: _public_subnets(ec2) & both, lambda p: p == both,
                      timeout_s=60.0, interval_s=2.0, description="both subnets public")
    assert got == both, f"after routing both tables the public set is {sorted(got)!r}, expected both"

    # --- state 3: unroute the MAIN table -> the implicit subnet flips back --------------------- #
    ec2.delete_route(RouteTableId=main_rt, DestinationCidrBlock="0.0.0.0/0")
    got = _poll_until(lambda: _public_subnets(ec2) & both, lambda p: p == {explicit_subnet},
                      timeout_s=60.0, interval_s=2.0,
                      description=f"only {explicit_subnet} public after unrouting the main table")
    assert got == {explicit_subnet}, (
        f"after deleting the main table's default route the public set is {sorted(got)!r}, expected "
        f"exactly [{explicit_subnet!r}] — the implicit subnet must stop being public, and an "
        f"implementation that caches publicness on the subnet never notices"
    )

    # --- state 4: unroute the EXPLICIT table -> back to neither ------------------------------- #
    ec2.delete_route(RouteTableId=explicit_rt, DestinationCidrBlock="0.0.0.0/0")
    got = _poll_until(lambda: _public_subnets(ec2) & both, lambda p: p == set(),
                      timeout_s=60.0, interval_s=2.0, description="neither subnet public")
    assert got == set(), (
        f"after both default routes were deleted the public set is {sorted(got)!r}, expected empty"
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
                    ec2.disassociate_route_table(AssociationId=a["RouteTableAssociationId"])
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
        if exc.response["Error"]["Code"] not in ("Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"):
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
