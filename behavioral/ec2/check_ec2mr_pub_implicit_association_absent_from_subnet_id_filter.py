"""ec2mr-pub-implicit-association-absent-from-subnet-id-filter."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-pub-implicit-association-absent-from-subnet-id-filter"
GROUP = "route-table-association-branches"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Both branches of the public-subnet derivation resolve: explicit association AND main.

    A subnet reaches its route table by explicit association or, absent one, the VPC's main table;
    `association.subnet-id` finds only the former while `association.main` resolves the latter.
    """
    ec2 = ctx.client("ec2")
    net = _network(ctx, ec2)

    # --- branch 1: the EXPLICIT association -------------------------------------------------- #
    explicit = _tables_for_subnet(ec2, net["public_subnet"])
    assert explicit == [net["public_rt"]], (
        f"the explicitly-associated subnet {net['public_subnet']!r} resolves to {explicit!r}, "
        f"expected exactly [{net['public_rt']!r}]"
    )
    assoc = [a for a in _table(ec2, net["public_rt"])["Associations"]
             if a.get("SubnetId") == net["public_subnet"]]
    assert len(assoc) == 1, (
        f"route table {net['public_rt']!r} should hold exactly one association for "
        f"{net['public_subnet']!r}, it holds {assoc!r}"
    )
    assert assoc[0]["Main"] is False, (
        f"an explicit subnet association must report Main=False, got {assoc[0]!r}"
    )
    assert assoc[0]["AssociationState"]["State"] == "associated", (
        f"association {assoc[0]['RouteTableAssociationId']!r} is not associated: {assoc[0]!r}"
    )

    # --- branch 2: the IMPLICIT association, which the subnet-id filter cannot see ------------ #
    implicit = _tables_for_subnet(ec2, net["implicit_subnet"])
    assert implicit == [], (
        f"the implicitly-associated subnet {net['implicit_subnet']!r} returned {implicit!r} for the "
        f"association.subnet-id filter — real AWS returns NOTHING there, because the subnet has no "
        f"association row of its own; a derivation that only queries this filter must therefore miss "
        f"it entirely"
    )
    main = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [net["vpc"]]},
                 {"Name": "association.main", "Values": ["true"]}])["RouteTables"]
    assert len(main) == 1, (
        f"VPC {net['vpc']!r} should have exactly one main route table, describe returned "
        f"{[t['RouteTableId'] for t in main]!r}"
    )
    assert main[0]["RouteTableId"] == net["main_rt"], (
        f"association.main resolved {main[0]['RouteTableId']!r}, expected {net['main_rt']!r}"
    )
    main_assoc = main[0]["Associations"]
    assert len(main_assoc) == 1 and main_assoc[0]["Main"] is True, (
        f"the main table's association set should be exactly one Main=True row, got {main_assoc!r}"
    )
    # An omission stays an omission: the main association carries NO SubnetId, which is precisely
    # why the subnet-id filter above is empty. An emulator that helpfully synthesises one row per
    # subnet here would make both filters agree and silently change the derivation's shape.
    assert "SubnetId" not in main_assoc[0], (
        f"the main route-table association must carry no SubnetId key, it carries "
        f"{main_assoc[0].get('SubnetId')!r} — an emulator filling this in makes the implicit branch "
        f"indistinguishable from the explicit one"
    )

    # --- the derivation itself, over both branches -------------------------------------------- #
    public = _public_subnets(ec2)
    assert net["public_subnet"] in public, (
        f"the explicitly-associated subnet {net['public_subnet']!r} is missing from the derived "
        f"public set {sorted(public)!r}"
    )
    assert net["implicit_subnet"] in public, (
        f"the implicitly-associated subnet {net['implicit_subnet']!r} is missing from the derived "
        f"public set {sorted(public)!r} — the main-table fallback is the branch that finds it"
    )
    assert net["private_subnet"] not in public, (
        f"the subnet explicitly associated to a table with no 0.0.0.0/0 route "
        f"({net['private_subnet']!r}) is in the derived public set {sorted(public)!r}"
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
    """Tag at CREATION. An untagged EC2 leak is invisible to tag-based cleanup and it bills."""
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "ec2-multiregion"}]}]


def _all_route_tables(ec2) -> list[dict]:
    """Every route table, paginated. The account is shared, so page one is not the answer."""
    out: list[dict] = []
    assert ec2.can_paginate("describe_route_tables"), (
        "describe_route_tables reports no paginator; the derivation cannot be bounded without one"
    )
    for page in ec2.get_paginator("describe_route_tables").paginate():
        out.extend(page["RouteTables"])
    return out


def _table(ec2, rtb: str) -> dict:
    tables = ec2.describe_route_tables(RouteTableIds=[rtb])["RouteTables"]
    assert len(tables) == 1, f"describe_route_tables({rtb!r}) returned {len(tables)} tables"
    return tables[0]


def _tables_for_subnet(ec2, subnet: str) -> list[str]:
    return sorted(t["RouteTableId"] for t in ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": [subnet]}])["RouteTables"])


def _is_public(table: dict) -> bool:
    """The public-subnet predicate: a 0.0.0.0/0 route targeting an igw-*."""
    return any(r.get("DestinationCidrBlock") == "0.0.0.0/0"
               and str(r.get("GatewayId", "")).startswith("igw-")
               for r in table.get("Routes") or [])


def _public_subnets(ec2) -> set[str]:
    """The full two-branch reference derivation, over live state."""
    explicit: set[str] = set()
    public: set[str] = set()
    main_public: dict[str, bool] = {}
    for t in _all_route_tables(ec2):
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
    """Derived, never hardcoded and never omitted.

    create_subnet with no AvailabilityZone lets AWS choose, and what it chooses need not offer the
    instance type a later RunInstances asks for (measured: us-east-1e, which does not offer
    t3.micro). AZ NAMES are per-account aliases for different physical zones, so a literal is the
    same gamble wearing a fixed name. Both catalogues are needed: offerings do not report zone
    state, and describe_availability_zones says nothing about instance types.
    """
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, (
        f"no available AZ in {ec2.meta.region_name!r} offers {instance_type!r}; offerings were "
        f"{sorted(offered)!r} — this region cannot run the check"
    )
    return usable[0]


def _network(ctx, ec2) -> dict:
    """One VPC: an igw-routed main table, an explicit public subnet, an explicit private subnet.

    Exactly one VPC on purpose: the account's VPC quota is a fixed 5 per region, unraised, so a
    check that wants two VPCs is not guaranteed to run.
    """
    name = ctx.unique_name("sim2real-ec2mr-")
    vpc = ec2.create_vpc(CidrBlock="10.190.0.0/16",
                         TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    # Registered IMMEDIATELY, before the next assertion: a failing assert must not leak the VPC.
    ctx.on_cleanup(lambda: _drop_vpc(ctx, vpc))
    _poll_until(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"],
                lambda s: s == "available", description=f"vpc {vpc} available")

    az = _usable_az(ec2)
    igw = ec2.create_internet_gateway(
        TagSpecifications=_tags("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _drop_igw(ctx, igw, vpc))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)

    main_rt = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc]},
                 {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
    # The MAIN table carries the default route, so every subnet with no explicit association of its
    # own is public through the implicit branch — the shape the default VPC has in all three
    # scenario regions, and the one the subnet-id filter cannot see.
    ec2.create_route(RouteTableId=main_rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)

    public_rt = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=_tags("route-table", name + "-pub"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _drop_rt(ctx, public_rt))
    ec2.create_route(RouteTableId=public_rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    private_rt = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=_tags("route-table", name + "-priv"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _drop_rt(ctx, private_rt))

    subnets = {}
    for label, cidr in (("public", "10.190.1.0/24"), ("private", "10.190.2.0/24"),
                        ("implicit", "10.190.3.0/24")):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                                TagSpecifications=_tags("subnet", f"{name}-{label}"))[
            "Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _drop_subnet(ctx, s))
        subnets[label] = sid
    ec2.associate_route_table(RouteTableId=public_rt, SubnetId=subnets["public"])
    ec2.associate_route_table(RouteTableId=private_rt, SubnetId=subnets["private"])
    return {"vpc": vpc, "igw": igw, "main_rt": main_rt, "public_rt": public_rt,
            "private_rt": private_rt, "public_subnet": subnets["public"],
            "private_subnet": subnets["private"], "implicit_subnet": subnets["implicit"]}


def _drop_rt(ctx, rtb: str) -> None:
    """Disassociate every non-main association, then delete. A failed delete raises."""
    from botocore.exceptions import ClientError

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
    from botocore.exceptions import ClientError

    try:
        ctx.client("ec2").delete_subnet(SubnetId=subnet)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
            raise


def _drop_igw(ctx, igw: str, vpc: str) -> None:
    """Detach BEFORE delete: an attached internet gateway raises DependencyViolation."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    try:
        ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    except ClientError as exc:
        # already detached is the normal case on a re-run
        if exc.response["Error"]["Code"] not in ("Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"):
            raise
    try:
        ec2.delete_internet_gateway(InternetGatewayId=igw)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInternetGatewayID.NotFound":
            raise


def _drop_vpc(ctx, vpc: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ctx.client("ec2").delete_vpc(VpcId=vpc)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
