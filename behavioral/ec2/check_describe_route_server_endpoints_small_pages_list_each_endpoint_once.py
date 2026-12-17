"""describe-route-server-endpoints-small-pages-list-each-endpoint-once."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-route-server-endpoints-small-pages-list-each-endpoint-once"
GROUP = "pagination"
SERVICES = ["ec2"]

# The smallest page DescribeRouteServerEndpoints accepts.
_PAGE = 5
# Two endpoints per subnet is the fixed per-route-server ceiling, so six take three subnets.
_SUBNETS = 3
_PER_SUBNET = 2


def _ignore_missing(fn, *codes):
    """Run a delete; only the resource's own not-found codes mean it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _settle(read, done, *, budget_s, what):
    """Re-read every 2 s until ``done`` holds; raise with the last value once the budget is spent."""
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s: last {value!r}")
        time.sleep(2)


def _endpoint_states(ec2, ids):
    found = ec2.describe_route_server_endpoints(RouteServerEndpointIds=sorted(ids))["RouteServerEndpoints"]
    return {e["RouteServerEndpointId"]: e["State"] for e in found}


def _association(ec2, rs_id, vpc_id):
    try:
        assocs = ec2.get_route_server_associations(RouteServerId=rs_id)["RouteServerAssociations"]
    except ClientError as exc:
        # A route server with no association left answers with this code rather than an empty list.
        if exc.response["Error"]["Code"] == "InvalidRouteServerId.NotAssociated":
            return None
        raise
    for a in assocs:
        if a["VpcId"] == vpc_id:
            return a["State"]
    return None


def _disassociate(ec2, rs_id, vpc_id):
    _ignore_missing(
        lambda: ec2.disassociate_route_server(RouteServerId=rs_id, VpcId=vpc_id),
        "InvalidRouteServerId.NotAssociated",
    )
    _settle(lambda: _association(ec2, rs_id, vpc_id), lambda s: s is None, budget_s=300,
            what="the route server association clearing")


def _all_pages(ec2, filters):
    pages, token = [], None
    for _ in range(50):
        kwargs = {"MaxResults": _PAGE, "Filters": filters}
        if token:
            kwargs["NextToken"] = token
        resp = ec2.describe_route_server_endpoints(**kwargs)
        pages.append([e["RouteServerEndpointId"] for e in resp["RouteServerEndpoints"]])
        token = resp.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"NextToken still returned after 50 pages of {_PAGE}: {pages!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeRouteServerEndpoints paged at its minimum MaxResults lists each of six endpoints
    exactly once across pages no larger than MaxResults, matching the unpaged listing."""
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-rsepage-")

    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": marker}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.91.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _ignore_missing(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnets = []
    for i in range(_SUBNETS):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.91.{i}.0/24", TagSpecifications=spec("subnet")
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            lambda s=subnet_id: _ignore_missing(lambda: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")
        )
        subnets.append(subnet_id)

    rs_id = ec2.create_route_server(AmazonSideAsn=64515, TagSpecifications=spec("route-server"))[
        "RouteServer"]["RouteServerId"]
    ctx.on_cleanup(lambda: _ignore_missing(
        lambda: ec2.delete_route_server(RouteServerId=rs_id), "InvalidRouteServerId.NotFound"))
    assert re.fullmatch(r"rs-[0-9a-f]{8,17}", rs_id), f"route server id shape: {rs_id!r}"

    ec2.associate_route_server(RouteServerId=rs_id, VpcId=vpc_id)
    ctx.on_cleanup(lambda: _disassociate(ec2, rs_id, vpc_id))
    _settle(lambda: _association(ec2, rs_id, vpc_id), lambda s: s == "associated", budget_s=300,
            what="the route server association")

    made = []
    # Registered before the endpoints, so it runs after every endpoint delete has been sent.
    ctx.on_cleanup(lambda: _settle(
        lambda: set(_endpoint_states(ec2, made).values()) - {"deleted"} if made else set(),
        lambda left: not left, budget_s=600, what="every endpoint deleted"))
    for subnet_id in subnets:
        for _ in range(_PER_SUBNET):
            endpoint_id = ec2.create_route_server_endpoint(
                RouteServerId=rs_id, SubnetId=subnet_id, TagSpecifications=spec("route-server-endpoint")
            )["RouteServerEndpoint"]["RouteServerEndpointId"]
            ctx.on_cleanup(lambda e=endpoint_id: _ignore_missing(
                lambda: ec2.delete_route_server_endpoint(RouteServerEndpointId=e),
                "InvalidRouteServerEndpointId.NotFound"))
            assert re.fullmatch(r"rse-[0-9a-f]{8,17}", endpoint_id), f"endpoint id shape: {endpoint_id!r}"
            made.append(endpoint_id)

    own = set(made)
    states = _settle(lambda: _endpoint_states(ec2, own), lambda st: set(st) == own and all(
        s == "available" for s in st.values()), budget_s=900, what="all six endpoints available")
    assert set(states.values()) == {"available"}, f"endpoint states: {sorted(states.values())!r}"

    mine = [{"Name": "tag:sim2real", "Values": [marker]}]
    unpaged = [e["RouteServerEndpointId"]
               for e in ec2.describe_route_server_endpoints(Filters=mine)["RouteServerEndpoints"]]
    pages = _all_pages(ec2, mine)
    sizes = [len(p) for p in pages]
    assert all(n <= _PAGE for n in sizes), f"a page held more than MaxResults={_PAGE}: sizes {sizes!r}"
    assert len(pages) >= 2, f"{len(own)} endpoints came back in a single page: sizes {sizes!r}"
    paged = [e for page in pages for e in page]
    assert sorted(paged) == sorted(own), (
        f"paging listed {sorted(paged)!r} under the tag filter, expected each of {sorted(own)!r} once"
    )
    assert sorted(unpaged) == sorted(own), (
        f"the unpaged listing under the tag filter holds {sorted(unpaged)!r}, expected {sorted(own)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
