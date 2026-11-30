"""route-table-association-subnet-id-filter-ignores-implicit-main-association."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "route-table-association-subnet-id-filter-ignores-implicit-main-association"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "ssm"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The `association.subnet-id` filter matches only EXPLICIT associations, so a subnet routed by
    the main table matches nothing until associated — and associating it to that same main table
    leaves both the implicit Main=True row and the new explicit per-subnet row on one table.
    """
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(
        CidrBlock="10.0.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ctx.client("ec2").delete_vpc(VpcId=vpc))

    az = _usable_az(ec2, "t3.micro")
    sid = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.0.1.0/24", AvailabilityZone=az,
        TagSpecifications=[{"ResourceType": "subnet",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: ctx.client("ec2").delete_subnet(SubnetId=sid))

    tables = _route_tables(ec2, [{"Name": "vpc-id", "Values": [vpc]}])
    assert len(tables) == 1, (
        f"a fresh VPC has exactly one route table, the main one; got "
        f"{[t['RouteTableId'] for t in tables]!r}"
    )
    main = tables[0]
    assert [a.get("Main") for a in main["Associations"]] == [True], (
        f"the only association on a fresh VPC's route table is the implicit main one; got "
        f"{main['Associations']!r}"
    )
    assert [r["DestinationCidrBlock"] for r in main["Routes"]] == ["10.0.0.0/16"], (
        f"the main table starts with only the local route; got {main['Routes']!r}"
    )

    # Branch 1: the implicit main association is NOT an `association.subnet-id` match.
    implicit = _route_tables(ec2, [{"Name": "association.subnet-id", "Values": [sid]}])
    assert implicit == [], (
        f"the association.subnet-id filter matches EXPLICIT associations only, so a subnet routed "
        f"by the main table must match nothing; got {[t['RouteTableId'] for t in implicit]!r}"
    )
    # ...and the main-table branch is how a correct derivation finds the routes anyway.
    by_main = _route_tables(ec2, [{"Name": "vpc-id", "Values": [vpc]},
                                  {"Name": "association.main", "Values": ["true"]}])
    assert [t["RouteTableId"] for t in by_main] == [main["RouteTableId"]], (
        f"the association.main=true filter is the fallback branch and must find the same table; got "
        f"{[t['RouteTableId'] for t in by_main]!r}"
    )

    igw = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: ctx.client("ec2").delete_internet_gateway(InternetGatewayId=igw))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: ctx.client("ec2").detach_internet_gateway(
        InternetGatewayId=igw, VpcId=vpc))

    ec2.create_route(RouteTableId=main["RouteTableId"], DestinationCidrBlock="0.0.0.0/0",
                     GatewayId=igw)
    assoc = ec2.associate_route_table(RouteTableId=main["RouteTableId"], SubnetId=sid)["AssociationId"]
    ctx.on_cleanup(lambda: ctx.client("ec2").disassociate_route_table(AssociationId=assoc))

    # Branch 2: with an EXPLICIT association the filter selects the table, and the derivation
    # "this subnet is public" resolves to the igw the route names.
    explicit = _route_tables(ec2, [{"Name": "association.subnet-id", "Values": [sid]}])
    assert [t["RouteTableId"] for t in explicit] == [main["RouteTableId"]], (
        f"after AssociateRouteTable the filter must select exactly that table; got "
        f"{[t['RouteTableId'] for t in explicit]!r}"
    )
    # The subnet was associated to the VPC's OWN main table, not a separate one, so that single
    # table must now carry BOTH the implicit Main=True row it always had AND the new explicit,
    # per-subnet row — associating a subnet to its own main table adds a row, it does not replace one.
    kinds = sorted((a.get("Main"), a.get("SubnetId")) for a in explicit[0]["Associations"])
    assert kinds == sorted([(True, None), (False, sid)]), (
        f"the main table must keep its implicit Main=True row alongside the new explicit row for "
        f"{sid!r}; got {explicit[0]['Associations']!r}"
    )
    default_routes = [r for r in explicit[0]["Routes"]
                      if r.get("DestinationCidrBlock") == "0.0.0.0/0"]
    assert len(default_routes) == 1, (
        f"exactly one default route was created; got {explicit[0]['Routes']!r}"
    )
    assert default_routes[0].get("GatewayId") == igw, (
        f"the default route's target is the internet gateway {igw!r} — that IS the derivation "
        f"'the subnet is public'; got {default_routes[0]!r}"
    )
    assert default_routes[0]["State"] == "active", (
        f"a route to an ATTACHED internet gateway is 'active', not 'blackhole'; got "
        f"{default_routes[0]['State']!r}"
    )


def _usable_az(ec2, instance_type: str) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, (
        f"no available AZ offers {instance_type!r}; offerings were {sorted(offered)!r}"
    )
    return usable[0]


def _route_tables(ec2, filters: list[dict]) -> list[dict]:
    """PAGINATED: a shared account can hold many route tables, so page one is not the answer."""
    out: list[dict] = []
    for page in ec2.get_paginator("describe_route_tables").paginate(Filters=filters):
        out.extend(page["RouteTables"])
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
