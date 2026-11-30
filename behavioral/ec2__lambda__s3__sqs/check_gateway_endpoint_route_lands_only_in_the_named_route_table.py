"""gateway-endpoint-route-lands-only-in-the-named-route-table."""
from __future__ import annotations

import ipaddress
import time

from behavioral_harness import tags

CHECK = "gateway-endpoint-route-lands-only-in-the-named-route-table"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "lambda", "s3", "sqs"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Creating an S3 Gateway endpoint adds a route, destined for THIS region's managed S3 prefix
    list and targeted at the endpoint, to the route table it NAMES in RouteTableIds — and to no
    other route table in the same VPC, even one built and read at the same moment.
    """
    network = ctx.network()
    vpc_id, cidr = network.vpc_id, network.cidr
    named = _isolated_subnet(ctx, vpc_id, cidr)
    unnamed = _isolated_subnet(ctx, vpc_id, cidr)
    local_route = {"DestinationCidrBlock": cidr, "GatewayId": "local"}

    for net in (named, unnamed):
        before = _routes(ctx, net["route_table"])
        assert before == [local_route], (
            f"a fresh route table already holds {before!r}; it must carry only the VPC-local route, or "
            f"the route the endpoint adds is not attributable"
        )

    created = _endpoint(
        ctx, VpcId=vpc_id, ServiceName=f"com.amazonaws.{ctx.region}.s3",
        VpcEndpointType="Gateway", RouteTableIds=[named["route_table"]],
    )
    prefix_list = _s3_prefix_list(ctx)

    # CreateVpcEndpoint returns as soon as the endpoint is 'available', and the route it injects into
    # the named route table appears a moment later — measured: the first DescribeRouteTables after the
    # create still showed only the local route. Poll for the ROUTE, which is the observable condition,
    # rather than for a duration.
    after = _poll(
        lambda: _routes(ctx, named["route_table"]),
        lambda routes: any("DestinationPrefixListId" in r for r in routes),
        timeout_s=120.0, interval_s=3.0,
        description=f"the gateway endpoint injected its route into {named['route_table']}",
    )
    assert len(after) == 2, (
        f"the named route table holds {after!r} after the endpoint was created, expected exactly the "
        f"local route plus one prefix-list route"
    )
    added = [r for r in after if r != local_route]
    assert added == [
        {"DestinationPrefixListId": prefix_list, "GatewayId": created["VpcEndpointId"]}
    ], (
        f"the endpoint added {added!r} to the named route table; it must add one route destined for "
        f"this region's S3 prefix list {prefix_list!r} and targeted at the endpoint "
        f"{created['VpcEndpointId']!r}"
    )

    # the route is to a PREFIX LIST, not to a CIDR: that is what makes it same-region by construction
    assert "DestinationCidrBlock" not in added[0], (
        f"the injected route is {added[0]!r}; a CIDR destination would be a fixed address range, while "
        f"the managed prefix list is what tracks the service's own addresses IN THIS REGION"
    )

    # there is still no egress on the named table: the endpoint is the ONLY thing this subnet can
    # reach besides the VPC
    gateways = sorted(r.get("GatewayId", "") for r in after)
    assert gateways == sorted(["local", created["VpcEndpointId"]]), (
        f"the named route table targets {gateways!r}; an internet or NAT gateway here would give the "
        f"subnet another path and the isolation claim would be false"
    )

    # the endpoint's OWN response names only the route table it was asked to serve
    assert (created["VpcEndpointType"], created["RouteTableIds"]) == ("Gateway", [named["route_table"]]), (
        f"the created endpoint reports type/route tables {created['VpcEndpointType']!r}/"
        f"{created['RouteTableIds']!r}, expected ('Gateway', {[named['route_table']]!r})"
    )

    # the TWIN, built and read from the same moment: RouteTableIds named only `named`, and by the time
    # its route has converged, AWS has had every chance to also touch `unnamed` if it ever would —
    # CreateVpcEndpoint's blast radius is the association it is given, not the VPC.
    unchanged = _routes(ctx, unnamed["route_table"])
    assert unchanged == [local_route], (
        f"the route table left off RouteTableIds now holds {unchanged!r}; CreateVpcEndpoint must touch "
        f"only the route table(s) it is given"
    )


# ===== plumbing (self-contained) =====
def _routes(ctx, route_table: str) -> list[dict]:
    """The route table's routes, reduced to (destination, target) so two snapshots compare cleanly."""
    tables = ctx.client("ec2").describe_route_tables(RouteTableIds=[route_table])["RouteTables"]
    assert len(tables) == 1, f"DescribeRouteTables returned {len(tables)} tables for {route_table!r}"
    out = []
    for route in tables[0]["Routes"]:
        reduced = {k: v for k, v in route.items()
                   if k in ("DestinationCidrBlock", "DestinationPrefixListId", "GatewayId",
                            "NatGatewayId")}
        out.append(reduced)
    return out


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` codes mean gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(probe, predicate, *, timeout_s=300.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _free_cidr(ctx, vpc_id: str, vpc_cidr: str) -> str:
    """The first /24 inside the VPC that overlaps no existing subnet.

    DERIVED, never a literal: the account is shared, so another run's leftovers occupy an unpredictable
    part of the range and a hardcoded block turns into InvalidSubnet.Conflict.
    """
    taken = []
    for page in ctx.client("ec2").get_paginator("describe_subnets").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    ):
        taken.extend(ipaddress.ip_network(s["CidrBlock"]) for s in page["Subnets"])
    for candidate in ipaddress.ip_network(vpc_cidr).subnets(new_prefix=24):
        if not any(candidate.overlaps(t) for t in taken):
            return str(candidate)
    raise AssertionError(
        f"no free /24 in {vpc_cidr} — {len(taken)} subnets already occupy it: "
        f"{sorted(str(t) for t in taken)!r}"
    )


def _usable_az(ctx) -> str:
    """An available AZ, DERIVED. A literal AZ name is a capacity gamble wearing a fixed name, and AZ
    names are per-account aliases for different physical zones."""
    zones = sorted(
        z["ZoneName"] for z in ctx.client("ec2").describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert zones, "no availability zone in this region reports state 'available'"
    return zones[0]


def _isolated_subnet(ctx, vpc_id: str, vpc_cidr: str) -> dict:
    """A subnet plus its OWN route table, holding only the VPC-local route.

    Isolated by construction: a fresh route table carries the local route and nothing else, so there is
    no path to an internet gateway or a NAT gateway. Associating it with the subnet is what takes the
    subnet out of the VPC's main table, and it is the one thing that makes the isolation a property of
    THIS subnet rather than of the VPC.

    No Lambda is ever attached to this subnet. Measured while authoring: a Lambda-managed ENI cannot be
    detached (OperationNotPermitted) or deleted while in use, Lambda releases it on its own schedule,
    and the subnet was still answering DependencyViolation after 610 s of retries. So a VPC-attached
    function makes teardown non-terminating, and every network fact these checks need is observable
    without one.
    """
    ec2 = ctx.client("ec2")
    tags = [{"Key": "Name", "Value": ctx.unique_name("sim2real-scn-net-")},
            {"Key": "sim2real", "Value": "api-and-observability"}]
    subnet = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_free_cidr(ctx, vpc_id, vpc_cidr), AvailabilityZone=_usable_az(ctx),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tags}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ctx, subnet))
    table = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "route-table", "Tags": tags}]
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound"
    ))
    association = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.disassociate_route_table(AssociationId=association),
        "InvalidAssociationID.NotFound",
    ))
    return {"vpc": vpc_id, "cidr": vpc_cidr, "subnet": subnet, "route_table": table}


def _delete_subnet(ctx, subnet: str) -> None:
    """Bounded retry, because a VPC-endpoint ENI is released asynchronously after the endpoint goes."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    deadline = time.monotonic() + 300.0
    while True:
        try:
            ec2.delete_subnet(SubnetId=subnet)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
            time.sleep(10)


def _endpoint(ctx, **kwargs) -> dict:
    """CreateVpcEndpoint with its delete registered immediately, before anything asserts."""
    ec2 = ctx.client("ec2")
    endpoint = ec2.create_vpc_endpoint(
        TagSpecifications=[{"ResourceType": "vpc-endpoint",
                            "Tags": [{"Key": "sim2real", "Value": "api-and-observability"}]}],
        **kwargs,
    )["VpcEndpoint"]
    ctx.on_cleanup(lambda: _delete_endpoint(ctx, endpoint["VpcEndpointId"]))
    return endpoint


def _delete_endpoint(ctx, endpoint_id: str) -> None:
    """Delete and wait for the ENI to go, so a following subnet delete is not racing it."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    deadline = time.monotonic() + 300.0
    while True:
        try:
            found = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
        except ClientError as exc:
            # DescribeVpcEndpoints RAISES for a fully deleted id rather than returning an empty list.
            if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
                return
            raise
        if not found or found[0]["State"] == "deleted":
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"endpoint {endpoint_id} did not reach 'deleted' within 300s")
        time.sleep(5)


def _s3_prefix_list(ctx) -> str:
    """The managed prefix list id for THIS region's S3, derived from the catalogue."""
    want = f"com.amazonaws.{ctx.region}.s3"
    for page in ctx.client("ec2").get_paginator("describe_prefix_lists").paginate():
        for entry in page["PrefixLists"]:
            if entry["PrefixListName"] == want:
                return entry["PrefixListId"]
    raise AssertionError(f"no managed prefix list named {want!r} exists in {ctx.region!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
