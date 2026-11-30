"""ec2mr-pub-route-gateway-id-filter-matches-client-side-derivation."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ec2mr-pub-route-gateway-id-filter-matches-client-side-derivation"
GROUP = "public-subnet-derivation-routes"
SERVICES = ["ec2"]

@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Server-side route filters select the same public route tables as a client-side Routes walk.

    Checked in three regions; a gateway id that routes nothing must select no table.
    """
    # The check's region plus two other commercial regions, sorted for a stable order.
    others = [r for r in ("us-east-1", "us-west-1", "us-west-2") if r != ctx.region][:2]
    regions = tuple(sorted([ctx.region, *others]))
    checked = 0
    for region in regions:
        ec2 = ctx.client("ec2", region=region)
        # The shared network guarantees at least one public route table in each region.
        network = ctx.network(region)
        # Every read is scoped to the shared network, so the sets hold only what the run created.
        scope = {"Name": "vpc-id", "Values": [network.vpc_id]}
        tables = _all_route_tables(ec2, scope)
        # A dropped page would silently shrink both sides of every set equality below.
        one_shot = {t["RouteTableId"] for t in ec2.describe_route_tables(
            Filters=[scope])["RouteTables"]}
        assert {t["RouteTableId"] for t in tables} == one_shot, (
            f"{region!r}: the paginated route-table walk returned "
            f"{sorted(t['RouteTableId'] for t in tables)!r} but the unpaginated call returned "
            f"{sorted(one_shot)!r}"
        )
        assert len(one_shot) >= 1, (
            f"region {region!r} reports {len(one_shot)} route tables; every VPC has at least a main "
            f"table, so the derivation has no input here"
        )

        client_side = {t["RouteTableId"] for t in tables if _is_public(t)}
        shared = {t["RouteTableId"] for t in tables if t.get("VpcId") == network.vpc_id}
        assert shared & client_side, (
            f"{region!r}: no route table of the shared network {network.vpc_id!r} is public by the "
            f"client-side predicate (tables {sorted(shared)!r}); its main table carries 0.0.0.0/0 -> igw-*"
        )

        # Server-side, by destination. This can be a superset of the public set: a 0.0.0.0/0 route
        # could target a NAT gateway or a virtual private gateway, so it is asserted as a superset.
        by_dest = {t["RouteTableId"] for t in ec2.describe_route_tables(
            Filters=[scope, {"Name": "route.destination-cidr-block",
                             "Values": ["0.0.0.0/0"]}])["RouteTables"]}
        assert client_side <= by_dest, (
            f"{region!r}: route.destination-cidr-block=0.0.0.0/0 returned {sorted(by_dest)!r}, which "
            f"is missing {sorted(client_side - by_dest)!r} — every igw-routed table has such a route "
            f"by construction"
        )

        # Server-side, by gateway. Filtered per gateway id and unioned, this is EXACTLY the public
        # set: a table matches iff it has some route to some internet gateway, and the only 0.0.0.0/0
        # entries in the shared network are the ones the derivation is about.
        igws = [g["InternetGatewayId"] for page in
                ec2.get_paginator("describe_internet_gateways").paginate(
                    Filters=[{"Name": "attachment.vpc-id", "Values": [network.vpc_id]}])
                for g in page["InternetGateways"]]
        assert igws, f"{region!r} reports no internet gateways, so the gateway filter has no input"
        by_gw: set[str] = set()
        for igw in igws:
            by_gw |= {t["RouteTableId"] for t in ec2.describe_route_tables(
                Filters=[scope, {"Name": "route.gateway-id", "Values": [igw]},
                         {"Name": "route.destination-cidr-block",
                          "Values": ["0.0.0.0/0"]}])["RouteTables"]}
        assert by_gw == client_side, (
            f"{region!r}: the server-side route.gateway-id + destination filters selected "
            f"{sorted(by_gw)!r} but the client-side walk over the same tables derived "
            f"{sorted(client_side)!r}"
        )

        # A gateway id that exists but routes nothing must select NOTHING, not everything — the
        # over-permissive failure a filter implementation reaches by ignoring its own arguments.
        absent = {t["RouteTableId"] for t in ec2.describe_route_tables(
            Filters=[{"Name": "route.gateway-id",
                      "Values": ["igw-00000000000000000"]}])["RouteTables"]}
        assert absent == set(), (
            f"{region!r}: route.gateway-id for a nonexistent gateway selected {sorted(absent)!r}, "
            f"expected nothing — a filter that is ignored rather than applied makes every table read "
            f"as public"
        )
        checked += 1

    assert checked == len(regions), (
        f"the derivation was compared in {checked} regions, expected {len(regions)}"
    )


# ===== helpers =====
def _all_route_tables(ec2, scope: dict) -> list[dict]:
    assert ec2.can_paginate("describe_route_tables"), "describe_route_tables reports no paginator"
    return [t for page in ec2.get_paginator("describe_route_tables").paginate(Filters=[scope])
            for t in page["RouteTables"]]


def _is_public(table: dict) -> bool:
    return any(r.get("DestinationCidrBlock") == "0.0.0.0/0"
               and str(r.get("GatewayId", "")).startswith("igw-")
               for r in table.get("Routes") or [])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
