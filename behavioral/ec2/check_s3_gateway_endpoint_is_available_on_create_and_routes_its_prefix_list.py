"""s3-gateway-endpoint-is-available-on-create-and-routes-its-prefix-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-gateway-endpoint-is-available-on-create-and-routes-its-prefix-list"
GROUP = "vpc-endpoints"
SERVICES = ["ec2"]


def _shaped(value, prefix: str) -> str:
    """``value`` when it has the documented ``<prefix>-<hex>`` id form; raises otherwise."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value), (
        f"expected a {prefix}- id, got {value!r}"
    )
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what: str, budget_s: float = 90.0):
    """``read()`` every 2 s until ``done(value)`` holds; raises naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _routes(ec2, rt_id: str) -> list[dict]:
    return ec2.describe_route_tables(RouteTableIds=[rt_id])["RouteTables"][0]["Routes"]


def _endpoints(ec2, vpc_id: str) -> list[dict]:
    pages = ec2.get_paginator("describe_vpc_endpoints").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )
    return [ep for page in pages for ep in page["VpcEndpoints"]]


def _delete_endpoint(ec2, vpc_id: str, endpoint_id: str) -> None:
    resp = ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    bad = [u for u in resp.get("Unsuccessful") or []
           if u["Error"]["Code"] != "InvalidVpcEndpoint.NotFound"]
    assert not bad, f"DeleteVpcEndpoints refused the endpoint: {bad!r}"
    _until(lambda: [ep["State"] for ep in _endpoints(ec2, vpc_id)
                    if ep["VpcEndpointId"] == endpoint_id],
           lambda states: all(s == "deleted" for s in states),
           "the endpoint leaving the VPC")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Gateway endpoint for S3 is already available in the CreateVpcEndpoint answer, and its route
    table gains an active route from the S3 prefix list to the endpoint; deleting it removes both.

    Reference: https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-s3.html
    """
    ec2 = ctx.client("ec2")

    def spec(kind: str) -> list[dict]:
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]

    vpc_id = _shaped(
        ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"], "vpc"
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    rt_id = _shaped(ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=spec("route-table")
    )["RouteTable"]["RouteTableId"], "rtb")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=rt_id),
                             "InvalidRouteTableID.NotFound"))

    service = f"com.amazonaws.{ctx.region}.s3"
    created = ec2.create_vpc_endpoint(
        VpcId=vpc_id,
        ServiceName=service,
        VpcEndpointType="Gateway",
        RouteTableIds=[rt_id],
        TagSpecifications=spec("vpc-endpoint"),
    )["VpcEndpoint"]
    endpoint_id = _shaped(created["VpcEndpointId"], "vpce")
    ctx.on_cleanup(lambda: _delete_endpoint(ec2, vpc_id, endpoint_id))

    assert created["State"] == "available", (
        f"CreateVpcEndpoint answered State {created['State']!r} for a Gateway endpoint"
    )
    assert created["VpcEndpointType"] == "Gateway" and created["ServiceName"] == service, (
        f"created endpoint is {created['VpcEndpointType']!r} for {created['ServiceName']!r}"
    )
    assert created["RouteTableIds"] == [rt_id], (
        f"created endpoint lists route tables {created['RouteTableIds']!r}, expected the one named"
    )

    listed = _endpoints(ec2, vpc_id)
    assert [(ep["VpcEndpointId"], ep["State"]) for ep in listed] == [(endpoint_id, "available")], (
        f"DescribeVpcEndpoints on the VPC lists {[(ep['VpcEndpointId'] == endpoint_id, ep['State']) for ep in listed]!r}"
    )

    lists = ec2.describe_prefix_lists(
        Filters=[{"Name": "prefix-list-name", "Values": [service]}]
    )["PrefixLists"]
    assert len(lists) == 1, f"expected one prefix list named {service!r}, got {len(lists)}"
    pl_id = _shaped(lists[0]["PrefixListId"], "pl")

    def endpoint_routes(routes: list[dict]) -> list[dict]:
        return [r for r in routes if r.get("GatewayId") == endpoint_id]

    routes = _until(lambda: _routes(ec2, rt_id), lambda rs: endpoint_routes(rs) != [],
                    "a route to the endpoint appearing")
    got = [(r.get("DestinationPrefixListId"), r.get("State"), r.get("Origin"))
           for r in endpoint_routes(routes)]
    assert got == [(pl_id, "active", "CreateRoute")], (
        f"the endpoint's routes are {got!r}, expected one active route from the S3 prefix list"
    )

    _delete_endpoint(ec2, vpc_id, endpoint_id)
    left = _until(lambda: _routes(ec2, rt_id), lambda rs: endpoint_routes(rs) == [],
                  "the endpoint's route leaving the route table")
    assert [r.get("GatewayId") for r in left] == ["local"], (
        f"after the delete the route table holds {[r.get('GatewayId') for r in left]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
