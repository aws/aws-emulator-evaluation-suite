"""ec2mr-pub-public-subnet-derivation-is-attributed-per-region."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-pub-public-subnet-derivation-is-attributed-per-region"
GROUP = "environment-fidelity"
SERVICES = ["ec2"]

#: The three regions are the subject, not an arbitrary pin: the claim under test is that each one's
#: own derivation stays independent of the other two, so the literal set is pinned to exactly the
#: regions being compared.
_REGIONS = ("us-east-1", "us-west-1", "us-west-2")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The public-subnet derivation is computed and attributed PER REGION, never as a merged total.

    Each region gets its own minted VPC and subnet, reachable only through the main-table fallback,
    and the three answers must PARTITION: every id belongs to exactly one region.
    """
    nets = {r: _network(ctx, ctx.client("ec2", region=r), r) for r in _REGIONS}
    # Every region is asked about all three minted VPCs; each must answer only for its own.
    own_vpcs = sorted(n["vpc"] for n in nets.values())
    per_region: dict[str, dict] = {}
    for region in _REGIONS:
        ec2 = ctx.client("ec2", region=region)
        net = nets[region]
        tables = _all_route_tables(ec2)
        subnets = _all_subnets(ec2, own_vpcs)
        # Not a truthiness test: every subnet the derivation will read must belong to a VPC the same
        # region reports. A bare `assert subnets` passes for whatever a stub returns, including
        # subnets attributed to a VPC that does not exist here.
        region_vpcs = {v["VpcId"] for v in ec2.describe_vpcs(
            Filters=[{"Name": "vpc-id", "Values": own_vpcs}])["Vpcs"]}
        orphans = sorted(s["SubnetId"] for s in subnets if s["VpcId"] not in region_vpcs)
        assert orphans == [], (
            f"{region!r} reports subnets {orphans!r} whose VpcId is not among the region's own VPCs "
            f"{sorted(region_vpcs)!r} — the derivation's main-table fallback is keyed on VpcId, so an "
            f"unresolvable one silently drops the subnet"
        )
        public = _public_subnets(tables, subnets)
        assert net["subnet"] in public, (
            f"{region!r} did not derive its own just-created subnet {net['subnet']!r} as public via "
            f"the main-table fallback: {sorted(public)!r} — its VPC's main route table carries a "
            f"0.0.0.0/0 route to an attached internet gateway and the subnet has no explicit "
            f"association, so only that fallback can find it"
        )
        per_region[region] = {
            "public": public,
            "all": {s["SubnetId"] for s in subnets},
            "vpcs": {s["VpcId"] for s in subnets},
        }

    # --- the three answers PARTITION: no subnet id is claimed by two regions ------------------- #
    for a, b in ((_REGIONS[0], _REGIONS[1]), (_REGIONS[0], _REGIONS[2]), (_REGIONS[1], _REGIONS[2])):
        shared = per_region[a]["all"] & per_region[b]["all"]
        assert shared == set(), (
            f"regions {a!r} and {b!r} both report subnets {sorted(shared)!r} — a regional EC2 "
            f"endpoint must only describe its own region's resources, so the per-region attribution "
            f"has collapsed into one namespace"
        )
        shared_vpcs = per_region[a]["vpcs"] & per_region[b]["vpcs"]
        assert shared_vpcs == set(), (
            f"regions {a!r} and {b!r} both report VPCs {sorted(shared_vpcs)!r}"
        )

    # --- each region's public set is a subset of its OWN subnets, and non-trivially so --------- #
    for region in _REGIONS:
        pub, allsub = per_region[region]["public"], per_region[region]["all"]
        assert pub <= allsub, (
            f"{region!r} derived public subnets {sorted(pub - allsub)!r} that are not in its own "
            f"subnet listing"
        )

    # --- the union is strictly larger than any one region, i.e. a merged total would be wrong --- #
    union = set().union(*(per_region[r]["all"] for r in _REGIONS))
    total = sum(len(per_region[r]["all"]) for r in _REGIONS)
    assert len(union) == total, (
        f"the three regions' subnet sets overlap: union has {len(union)} ids but the per-region "
        f"counts sum to {total}"
    )
    for region in _REGIONS:
        assert per_region[region]["all"] != union, (
            f"{region!r} reports the entire cross-region subnet union ({len(union)} ids) as its own — "
            f"this is what a single-namespace emulator looks like from inside one region"
        )


# ===== helpers =====
def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _usable_az(ec2) -> str:
    """Any available AZ in this region — no instance is launched, so no type offering matters."""
    azs = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
    assert azs, f"no available AZ in {ec2.meta.region_name!r}"
    return sorted(z["ZoneName"] for z in azs)[0]


def _network(ctx, ec2, region: str) -> dict:
    """One minted VPC and subnet, routed through the main table to an attached IGW.

    The subnet gets no explicit route-table association, so only the main-table fallback can make it
    public — fresh per region, so the per-region claim never depends on what the account already
    holds there.
    """
    name = ctx.unique_name("sim2real-ec2mr-pub-")
    tags_for = lambda kind: [{"ResourceType": kind, "Tags": [  # noqa: E731
        {"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "ec2-multiregion"}]}]

    vpc = ec2.create_vpc(CidrBlock="10.91.0.0/16", TagSpecifications=tags_for("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda ec2=ec2, vpc=vpc: _drop_vpc(ec2, vpc))
    _poll_until(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"], lambda s: s == "available",
                description=f"vpc {vpc} available in {region!r}")

    igw = ec2.create_internet_gateway(
        TagSpecifications=tags_for("internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda ec2=ec2, igw=igw, vpc=vpc: _drop_igw(ec2, igw, vpc))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)

    main_rt = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc]},
                 {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
    ec2.create_route(RouteTableId=main_rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)

    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.91.1.0/24", AvailabilityZone=_usable_az(ec2),
                               TagSpecifications=tags_for("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda ec2=ec2, subnet=subnet: _drop_subnet(ec2, subnet))
    return {"vpc": vpc, "igw": igw, "subnet": subnet}


def _drop_subnet(ec2, subnet: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ec2.delete_subnet(SubnetId=subnet)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
            raise


def _drop_igw(ec2, igw: str, vpc: str) -> None:
    """Detach BEFORE delete: an attached internet gateway raises DependencyViolation."""
    from botocore.exceptions import ClientError

    try:
        ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in (
                "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"):
            raise
    try:
        ec2.delete_internet_gateway(InternetGatewayId=igw)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInternetGatewayID.NotFound":
            raise


def _drop_vpc(ec2, vpc: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ec2.delete_vpc(VpcId=vpc)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


def _all_route_tables(ec2) -> list[dict]:
    """Every route table, paginated. The account is shared, so page one is not the answer."""
    assert ec2.can_paginate("describe_route_tables"), (
        "describe_route_tables reports no paginator; the derivation cannot be bounded without one"
    )
    return [t for page in ec2.get_paginator("describe_route_tables").paginate()
            for t in page["RouteTables"]]


def _all_subnets(ec2, vpcs: list[str]) -> list[dict]:
    assert ec2.can_paginate("describe_subnets"), "describe_subnets reports no paginator"
    return [s for page in ec2.get_paginator("describe_subnets").paginate(
        Filters=[{"Name": "vpc-id", "Values": vpcs}]) for s in page["Subnets"]]


def _is_public(table: dict) -> bool:
    """The public-subnet predicate: a 0.0.0.0/0 route whose target is an igw-*."""
    return any(r.get("DestinationCidrBlock") == "0.0.0.0/0"
               and str(r.get("GatewayId", "")).startswith("igw-")
               for r in table.get("Routes") or [])


def _public_subnets(tables: list[dict], subnets: list[dict]) -> set[str]:
    """The reference derivation: explicit associations, then the main-table fallback."""
    explicit: set[str] = set()
    public: set[str] = set()
    main_public: dict[str, bool] = {}
    for t in tables:
        pub = _is_public(t)
        for a in t.get("Associations") or []:
            if a.get("Main"):
                main_public[t["VpcId"]] = pub
            elif a.get("SubnetId"):
                explicit.add(a["SubnetId"])
                if pub:
                    public.add(a["SubnetId"])
    for s in subnets:
        if s["SubnetId"] not in explicit and main_public.get(s["VpcId"]):
            public.add(s["SubnetId"])
    return public


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
