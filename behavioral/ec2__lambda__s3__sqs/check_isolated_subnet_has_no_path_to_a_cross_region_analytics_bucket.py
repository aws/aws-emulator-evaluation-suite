"""isolated-subnet-has-no-path-to-a-cross-region-analytics-bucket."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "isolated-subnet-has-no-path-to-a-cross-region-analytics-bucket"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "lambda", "s3", "sqs"]


@tags("axis:negative-delivery", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Gateway endpoint's injected route lands only on the route table named in RouteTableIds:
    the isolated subnet's table gets it and reaches this region's S3 only, never the cross-region
    analytics bucket, while a second table in the same VPC that was never named reaches nothing.
    """
    net = ctx.network()
    wired = _isolated_subnet(ctx, net.vpc_id, net.cidr)
    bare = _bare_route_table(ctx, net.vpc_id)
    endpoint = _endpoint(
        ctx, VpcId=net.vpc_id, ServiceName=f"com.amazonaws.{ctx.region}.s3",
        VpcEndpointType="Gateway", RouteTableIds=[wired["route_table"]],
    )

    other = _other_region(ctx)
    analytics = _bucket_in(ctx, other, "sim2real-scn-analytics-")
    local = _bucket_in(ctx, ctx.region, "sim2real-scn-local-")

    # LEG 1 — the subnet resolves to the route table THIS check made, and that table starts with
    # no egress: if it still used the VPC's main table the isolation would be the account's, not
    # this subnet's.
    tables = _tables_for_subnet(ctx, wired["subnet"])
    assert tables == [wired["route_table"]], (
        f"the subnet resolves to route tables {tables!r}, expected only "
        f"{wired['route_table']!r}"
    )
    before = _routes(ctx, wired["route_table"])
    egress = [r for r in before if r.get("GatewayId", "").startswith("igw-") or r.get("NatGatewayId")]
    assert egress == [], (
        f"the subnet's route table holds egress routes {egress!r} before the endpoint exists; "
        f"with a path to an internet or NAT gateway there would be no fault to diagnose"
    )

    # LEG 2 — CreateVpcEndpoint(RouteTableIds=[wired]) only ever touches the table it was given.
    # CreateVpcEndpoint returns before the route it injects is visible — measured: the first
    # DescribeRouteTables after the create still showed only the local route. Poll for the ROUTE.
    prefix_list = _s3_prefix_list(ctx)
    after_wired = _poll(
        lambda: _routes(ctx, wired["route_table"]),
        lambda found: any("DestinationPrefixListId" in r for r in found),
        timeout_s=120.0, interval_s=3.0,
        description=f"the gateway endpoint injected its route into {wired['route_table']}",
    )
    wired_pl_routes = [r for r in after_wired if "DestinationPrefixListId" in r]
    assert wired_pl_routes == [
        {"DestinationPrefixListId": prefix_list, "GatewayId": endpoint["VpcEndpointId"]}
    ], (
        f"the wired table's prefix-list routes are {wired_pl_routes!r}, expected exactly one to "
        f"this region's S3 prefix list {prefix_list!r} via {endpoint['VpcEndpointId']!r}"
    )
    # Read only AFTER the poll above confirmed the route had time to propagate: a target that
    # (incorrectly) broadcasts the route VPC-wide instead of to the named table has had the same
    # window to show it here.
    bare_pl_routes = [r for r in _routes(ctx, bare) if "DestinationPrefixListId" in r]
    assert bare_pl_routes == [], (
        f"route table {bare!r}, never named in the endpoint's RouteTableIds, shows prefix-list "
        f"routes {bare_pl_routes!r}; the injected route must be scoped to the table the endpoint "
        f"was actually given"
    )

    # The REGION SEGMENT, not the suffix. Measured: this region publishes com.amazonaws.<region>.ipv6.s3
    # beside com.amazonaws.<region>.s3, so a suffix test on ".s3" reads the IPv6 variant of the SAME
    # region as a foreign one.
    foreign = sorted(
        n for n in _prefix_list_names(ctx) if n.endswith(".s3") and n.split(".")[2] != ctx.region
    )
    assert foreign == [], (
        f"{ctx.region!r} publishes S3 prefix lists whose region segment is not its own ({foreign!r}), so "
        f"a route to {other!r} S3 would be constructible from here and the same-region-only guarantee "
        f"would not hold"
    )

    # LEG 3 — the analytics bucket really is in the other region
    analytics_region = _region_of(ctx, other, analytics)
    assert analytics_region == other, (
        f"the analytics bucket reports region {analytics_region!r}, expected {other!r} — the whole "
        f"derivation is premised on it being outside the VPC's region"
    )
    assert analytics_region != ctx.region, (
        f"the analytics bucket is in {analytics_region!r}, the same region as the VPC; there would be "
        f"no cross-region hop and no fault"
    )

    # THE COMPOSITION — the wired table's one path covers its own region and nothing else
    covered = _prefix_list_regions(ctx, prefix_list)
    assert analytics_region not in covered, (
        f"the prefix list {prefix_list!r} covers {sorted(covered)!r}, which includes the analytics "
        f"bucket's region {analytics_region!r} — a same-region prefix list must not carry another "
        f"region's service addresses"
    )
    local_region = _region_of(ctx, ctx.region, local)
    assert local_region in covered, (
        f"the same-region control bucket reports region {local_region!r}, which is not in "
        f"{sorted(covered)!r} — without a bucket the wired table CAN reach, 'no path' would be a "
        f"statement about the table reaching nothing at all"
    )
    # ...while the bare table, named nowhere, has zero prefix-list routes (asserted above) and so
    # covers zero regions — not even its own.


def _tables_for_subnet(ctx, subnet: str) -> list[str]:
    """PAGINATED route table ids explicitly associated with *subnet*."""
    found: list[str] = []
    for page in ctx.client("ec2").get_paginator("describe_route_tables").paginate(
        Filters=[{"Name": "association.subnet-id", "Values": [subnet]}]
    ):
        found.extend(t["RouteTableId"] for t in page["RouteTables"])
    return found


def _routes(ctx, route_table: str) -> list[dict]:
    tables = ctx.client("ec2").describe_route_tables(RouteTableIds=[route_table])["RouteTables"]
    assert len(tables) == 1, f"DescribeRouteTables returned {len(tables)} tables for {route_table!r}"
    return [{k: v for k, v in route.items()
             if k in ("DestinationCidrBlock", "DestinationPrefixListId", "GatewayId", "NatGatewayId")}
            for route in tables[0]["Routes"]]


def _prefix_list_names(ctx) -> set[str]:
    names: set[str] = set()
    for page in ctx.client("ec2").get_paginator("describe_prefix_lists").paginate():
        names.update(p["PrefixListName"] for p in page["PrefixLists"])
    return names


def _prefix_list_regions(ctx, prefix_list: str) -> set[str]:
    """The regions a managed prefix list's NAME declares it serves.

    Derived from the catalogue rather than from the address blocks: the blocks are opaque, but the name
    `com.amazonaws.<region>.s3` is the service's own statement of which region's addresses it tracks,
    and that statement is what a route to it means.
    """
    for page in ctx.client("ec2").get_paginator("describe_prefix_lists").paginate():
        for entry in page["PrefixLists"]:
            if entry["PrefixListId"] == prefix_list:
                parts = entry["PrefixListName"].split(".")
                return {parts[2]} if len(parts) >= 4 else set()
    raise AssertionError(f"prefix list {prefix_list!r} is not in this region's catalogue")


def _region_of(ctx, client_region: str, bucket: str) -> str:
    """The bucket's region. us-east-1 is encoded as the ABSENCE of LocationConstraint."""
    location = ctx.client("s3", region=client_region).get_bucket_location(Bucket=bucket)
    return location.get("LocationConstraint") or "us-east-1"


def _free_cidr(ctx, vpc_id: str, vpc_cidr: str) -> str:
    """The first /24 that overlaps no existing subnet. DERIVED: the account is shared, so a literal block
    turns into InvalidSubnet.Conflict against another run's leftovers."""
    taken = []
    for page in ctx.client("ec2").get_paginator("describe_subnets").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    ):
        taken.extend(ipaddress.ip_network(s["CidrBlock"]) for s in page["Subnets"])
    for candidate in ipaddress.ip_network(vpc_cidr).subnets(new_prefix=24):
        if not any(candidate.overlaps(t) for t in taken):
            return str(candidate)
    raise AssertionError(f"no free /24 in {vpc_cidr}; {len(taken)} subnets already occupy it")


def _usable_az(ctx) -> str:
    zones = sorted(
        z["ZoneName"] for z in ctx.client("ec2").describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert zones, "no availability zone in this region reports state 'available'"
    return zones[0]


def _teardown(undo, *not_found: str):
    """Run undo(), raising unless the failure is the resource's own not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _isolated_subnet(ctx, vpc_id: str, vpc_cidr: str) -> dict:
    """A subnet plus its OWN route table, holding only the VPC-local route."""
    ec2 = ctx.client("ec2")
    tags_spec = [{"Key": "Name", "Value": ctx.unique_name("sim2real-scn-net-")},
                 {"Key": "sim2real", "Value": "api-and-observability"}]
    subnet = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_free_cidr(ctx, vpc_id, vpc_cidr), AvailabilityZone=_usable_az(ctx),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tags_spec}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ctx, subnet))
    table = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "route-table", "Tags": tags_spec}]
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=table),
                              "InvalidRouteTableID.NotFound"))
    association = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=association),
                              "InvalidAssociationID.NotFound"))
    return {"vpc": vpc_id, "cidr": vpc_cidr, "subnet": subnet, "route_table": table}


def _bare_route_table(ctx, vpc_id: str) -> str:
    """A second route table in the same VPC, associated with nothing and never named in any
    endpoint's RouteTableIds — the twin that proves route injection is scoped to the table it was
    actually given rather than to the VPC as a whole."""
    ec2 = ctx.client("ec2")
    table = ec2.create_route_table(
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "route-table",
                            "Tags": [{"Key": "Name", "Value": ctx.unique_name("sim2real-scn-bare-")},
                                     {"Key": "sim2real", "Value": "api-and-observability"}]}],
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=table),
                              "InvalidRouteTableID.NotFound"))
    return table


def _delete_subnet(ctx, subnet: str) -> None:
    ec2 = ctx.client("ec2")
    deadline = time.monotonic() + 300.0
    while time.monotonic() < deadline:
        try:
            ec2.delete_subnet(SubnetId=subnet)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation":
                raise
            time.sleep(10)
    raise AssertionError(f"subnet {subnet} still has dependencies after 300s")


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
    result = ctx.client("ec2").delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    unsuccessful = [u for u in result.get("Unsuccessful", [])
                    if u.get("Error", {}).get("Code") != "InvalidVpcEndpointId.NotFound"]
    if unsuccessful:
        raise RuntimeError(f"delete_vpc_endpoints left {endpoint_id} undeleted: {unsuccessful!r}")


def _s3_prefix_list(ctx) -> str:
    want = f"com.amazonaws.{ctx.region}.s3"
    for page in ctx.client("ec2").get_paginator("describe_prefix_lists").paginate():
        for entry in page["PrefixLists"]:
            if entry["PrefixListName"] == want:
                return entry["PrefixListId"]
    raise AssertionError(f"no managed prefix list named {want!r} exists in {ctx.region!r}")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _other_region(ctx) -> str:
    """A region that is not the one under test. DERIVED, because the account's region is not fixed and a
    literal would make the cross-region claim vacuous whenever the two happened to match."""
    return "us-west-2" if ctx.region == "us-east-1" else "us-east-1"


def _bucket_in(ctx, region: str, prefix: str) -> str:
    """A bucket in *region*. CreateBucketConfiguration must be OMITTED for us-east-1 and present
    elsewhere: us-east-1 is the API's default location and rejects being named explicitly."""
    s3 = ctx.client("s3", region=region)
    bucket = ctx.unique_name(prefix)
    if region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region})
    ctx.on_cleanup(lambda: _drop_bucket(ctx, region, bucket))
    return bucket


def _drop_bucket(ctx, region: str, bucket: str) -> None:
    s3 = ctx.client("s3", region=region)
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objects = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                   for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objects:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objects})
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
