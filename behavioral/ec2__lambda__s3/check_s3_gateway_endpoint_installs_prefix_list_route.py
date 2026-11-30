"""s3-gateway-endpoint-installs-prefix-list-route."""

from __future__ import annotations

import time


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "s3-gateway-endpoint-installs-prefix-list-route"
GROUP = "arn-resolution"
SERVICES = ['ec2', 'lambda', 's3']


_XSVC_PREFIX = "sim2real-xsvc-"


def _tags_kv():
    return [{"Key": "sim2real", "Value": "streaming-and-iot"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _xname(ctx, kind):
    """A unique resource name: sim2real-xsvc-<kind>-<uuid>."""
    return ctx.unique_name(f"{_XSVC_PREFIX}{kind}-")


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result, or raise."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


#: An error code meaning the target is already gone. A teardown that finds nothing to do has
#: succeeded, and raising for it would make every check that deletes its own resources on the
#: happy path look like it leaked.
_ABSENT_CODES = ("NotFound", "NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException")


def _teardown(fn):
    """Run a teardown step. Returns if the target is already gone, otherwise raises."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(code.endswith(a) or code == a for a in _ABSENT_CODES):
            return
        raise


def _own_vpc(ctx, cidr, subnet_cidr):
    """A throwaway VPC + subnet with an AZ DERIVED from what the region offers, plus cleanup.

    Never a hardcoded AZ: AZ names are per-account aliases for different physical zones, so the one
    that worked here is a different zone in the next account.
    """
    ec2 = ctx.client("ec2")
    spec = [{"ResourceType": "vpc", "Tags": _tags_kv()}]
    vpc_id = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc_id)))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, f"no available AZ in {ctx.region}; describe_availability_zones returned {zones!r}"
    sub = ec2.create_subnet(VpcId=vpc_id, CidrBlock=subnet_cidr, AvailabilityZone=zones[0],
                            TagSpecifications=[{"ResourceType": "subnet",
                                                "Tags": _tags_kv()}])["Subnet"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=sub["SubnetId"])))
    main = [r["RouteTableId"] for r in ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["RouteTables"]
        if any(a.get("Main") for a in r.get("Associations") or [])]
    return {"vpc": vpc_id, "subnet": sub, "main_rtb": main[0] if main else ""}


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateVpcEndpoint's RouteTableIds installs a prefix-list route into that table, not
    reflected in the endpoint's own response, and only visible after an asynchronous delay;
    deleting the endpoint withdraws the route on the same delay.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateVpcEndpoint.html
    """
    ec2 = ctx.client("ec2")
    est = _own_vpc(ctx, "10.83.0.0/16", "10.83.1.0/24")
    assert est["main_rtb"], f"the new VPC {est['vpc']} has no main route table: {est!r}"

    # The S3 managed prefix list id is per-REGION and must never be a literal: pl-63a5400a
    # is the us-east-1 id only.
    pls = ec2.describe_managed_prefix_lists(Filters=[
        {"Name": "prefix-list-name", "Values": [f"com.amazonaws.{ctx.region}.s3"]}])["PrefixLists"]
    assert len(pls) == 1, (
        f"expected exactly one AWS-managed S3 prefix list in {ctx.region}, got {pls!r}"
    )
    pl_id = pls[0]["PrefixListId"]

    before = ec2.describe_route_tables(RouteTableIds=[est["main_rtb"]])["RouteTables"][0]["Routes"]
    assert [r for r in before if r.get("DestinationPrefixListId")] == [], (
        f"the fresh route table already carries a prefix-list route: {before!r}"
    )

    endpoint = ec2.create_vpc_endpoint(
        VpcId=est["vpc"], ServiceName=f"com.amazonaws.{ctx.region}.s3",
        VpcEndpointType="Gateway", RouteTableIds=[est["main_rtb"]],
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": _tags_kv()}],
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint])))

    # MEASURED, and it corrected a first guess: the route is installed ASYNCHRONOUSLY even on the
    # create path. A first attempt asserted it was already present on the first describe and
    # MISMATCHed against real AWS, while an earlier ad-hoc probe saw it because a few unrelated API
    # round trips had elapsed. So it is polled, and the deadline is the assertion.
    pl_routes = _poll_until(
        lambda: [r for r in ec2.describe_route_tables(
            RouteTableIds=[est["main_rtb"]])["RouteTables"][0]["Routes"]
            if r.get("DestinationPrefixListId")],
        lambda rs: len(rs) == 1, timeout_s=180.0, interval_s=5.0,
        description=f"CreateVpcEndpoint with RouteTableIds installed one prefix-list route")
    assert len(pl_routes) == 1, (
        f"CreateVpcEndpoint with RouteTableIds must install exactly one prefix-list route; the "
        f"route table holds {pl_routes!r}"
    )
    assert pl_routes[0]["DestinationPrefixListId"] == pl_id, (
        f"the installed route targets prefix list {pl_routes[0]['DestinationPrefixListId']!r}, "
        f"expected the region's S3 managed list {pl_id!r}"
    )
    assert pl_routes[0]["GatewayId"] == endpoint, (
        f"the route's GatewayId is {pl_routes[0]['GatewayId']!r}, expected the endpoint {endpoint!r}"
        f" — a route pointing anywhere else sends S3 traffic to the wrong place"
    )
    assert pl_routes[0]["Origin"] == "CreateRoute", (
        f"the route's Origin is {pl_routes[0]['Origin']!r}, expected 'CreateRoute': it was written "
        f"by the endpoint, not inherited from the route table's creation"
    )
    assert pl_routes[0]["State"] == "active", (
        f"the route's State is {pl_routes[0]['State']!r}, expected 'active'"
    )

    # Deleting the endpoint withdraws the route. Asserted by POLL, not by a single look: the
    # withdrawal is asynchronous (measured ~20s), so a single describe would false-fail.
    ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint])
    left = _poll_until(
        lambda: [r for r in ec2.describe_route_tables(
            RouteTableIds=[est["main_rtb"]])["RouteTables"][0]["Routes"]
            if r.get("DestinationPrefixListId")],
        lambda rs: rs == [], timeout_s=180.0, interval_s=5.0,
        description=f"prefix-list route withdrawn after deleting {endpoint}")
    assert left == [], f"the prefix-list route outlived its endpoint: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
