"""delete-gateway-endpoints-all-succeed-empty-unsuccessful-and-routes-removed."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-gateway-endpoints-all-succeed-empty-unsuccessful-and-routes-removed"
GROUP = "vpc-endpoints"
SERVICES = ["ec2"]


def _tagspec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK},
                                             {"Key": "Name", "Value": name}]}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _id_form(value, prefix: str) -> str:
    """``value`` unchanged once it matches the documented ``<prefix>-<hex>`` id form."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value), (
        f"expected a {prefix}- id, got {value!r}"
    )
    return value


def _wait(read, done, what: str, budget_s: float = 180.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _live_endpoints(ec2, vpc_id: str) -> dict:
    """Endpoint id -> state for the VPC's endpoints that are not yet deleted."""
    found = {}
    pages = ec2.get_paginator("describe_vpc_endpoints").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )
    for page in pages:
        for ep in page["VpcEndpoints"]:
            if ep["State"].lower() != "deleted":
                found[ep["VpcEndpointId"]] = ep["State"]
    return found


def _endpoint_routes(ec2, rt_id: str) -> dict:
    """Prefix list id -> gateway id for the route table's endpoint routes."""
    table = ec2.describe_route_tables(RouteTableIds=[rt_id])["RouteTables"][0]
    return {
        r["DestinationPrefixListId"]: r.get("GatewayId")
        for r in table["Routes"]
        if "DestinationPrefixListId" in r
    }


def _delete_endpoint(ec2, endpoint_id: str) -> None:
    out = ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    bad = [u for u in out.get("Unsuccessful", [])
           if u["Error"]["Code"] != "InvalidVpcEndpoint.NotFound"]
    if bad:
        raise AssertionError(f"endpoint delete reported {bad!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """Deleting every endpoint named in one DeleteVpcEndpoints call answers an empty Unsuccessful
    list, removes each gateway endpoint's prefix-list route from its route table, and a repeat
    delete of the same ids reports each one as not found.
    """
    ec2 = ctx.client("ec2")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/16", TagSpecifications=_tagspec("vpc", ctx.unique_name("sim2real-gwe-"))
    )["Vpc"]["VpcId"]
    _id_form(vpc_id, "vpc")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    rt_id = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=_tagspec("route-table", ctx.unique_name("sim2real-gwe-rt-"))
    )["RouteTable"]["RouteTableId"]
    _id_form(rt_id, "rtb")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=rt_id),
                             "InvalidRouteTableID.NotFound"))

    services = [f"com.amazonaws.{ctx.region}.s3", f"com.amazonaws.{ctx.region}.dynamodb"]
    endpoints = {}
    for svc in services:
        ep = ec2.create_vpc_endpoint(
            VpcId=vpc_id, ServiceName=svc, VpcEndpointType="Gateway", RouteTableIds=[rt_id],
            TagSpecifications=_tagspec("vpc-endpoint", ctx.unique_name("sim2real-gwe-ep-")),
        )["VpcEndpoint"]
        eid = _id_form(ep["VpcEndpointId"], "vpce")
        ctx.on_cleanup(lambda e=eid: _delete_endpoint(ec2, e))
        endpoints[eid] = svc

    lists = {}
    for pl in ec2.describe_prefix_lists(
        Filters=[{"Name": "prefix-list-name", "Values": services}]
    )["PrefixLists"]:
        lists[pl["PrefixListName"]] = pl["PrefixListId"]
    assert set(lists) == set(services), f"prefix lists found for {sorted(lists)!r}"
    want_routes = {lists[svc]: eid for eid, svc in endpoints.items()}

    _wait(lambda: _live_endpoints(ec2, vpc_id),
          lambda live: set(live) == set(endpoints)
          and all(s.lower() == "available" for s in live.values()),
          "both gateway endpoints available")
    routes = _wait(lambda: _endpoint_routes(ec2, rt_id), lambda r: r == want_routes,
                   "one prefix-list route per gateway endpoint")
    assert routes == want_routes, f"route table endpoint routes were {routes!r}"

    ids = sorted(endpoints)
    out = ec2.delete_vpc_endpoints(VpcEndpointIds=ids)
    assert out["Unsuccessful"] == [], (
        f"deleting two live endpoints reported Unsuccessful={out['Unsuccessful']!r}, expected []"
    )

    live = _wait(lambda: _live_endpoints(ec2, vpc_id), lambda v: v == {},
                 "both endpoints gone from the VPC")
    assert live == {}, f"endpoints still listed after the delete: {live!r}"
    routes = _wait(lambda: _endpoint_routes(ec2, rt_id), lambda r: r == {},
                   "endpoint routes removed from the route table")
    assert routes == {}, f"endpoint routes left in the route table: {routes!r}"

    again = ec2.delete_vpc_endpoints(VpcEndpointIds=ids)["Unsuccessful"]
    got = sorted((u["ResourceId"], u["Error"]["Code"], u["Error"]["Message"]) for u in again)
    want = sorted(
        (i, "InvalidVpcEndpoint.NotFound", f"user {ctx.account} does not own a resource {i}")
        for i in ids
    )
    assert got == want, f"a repeat delete of deleted endpoints reported {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
