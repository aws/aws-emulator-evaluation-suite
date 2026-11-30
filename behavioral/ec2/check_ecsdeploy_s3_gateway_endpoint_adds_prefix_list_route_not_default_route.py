"""ecsdeploy-s3-gateway-endpoint-adds-prefix-list-route-not-default-route."""

from __future__ import annotations

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsdeploy-s3-gateway-endpoint-adds-prefix-list-route-not-default-route"
GROUP = "derivation"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An S3 gateway endpoint adds a route to the region's S3 prefix list targeting the endpoint, no
    0.0.0.0/0 route, and only in its own VPC (DescribeVpcEndpoints counts 1 here, 0 in a sibling VPC)."""
    ec2 = ctx.client("ec2")
    vpc = _vpc(ctx, ec2, "10.109.0.0/16")
    sibling = _vpc(ctx, ec2, "10.110.0.0/16")
    (az,) = _azs(ec2, 1)
    _, rt = _isolated_subnet(ctx, ec2, vpc, "10.109.0.0/19", az)
    service = f"com.amazonaws.{ctx.region}.s3"
    pls = ec2.describe_prefix_lists(Filters=[{"Name": "prefix-list-name", "Values": [service]}])["PrefixLists"]
    assert len(pls) == 1, f"the region publishes one S3 prefix list; got {pls!r}"
    pl = pls[0]["PrefixListId"]

    ep = ec2.create_vpc_endpoint(VpcId=vpc, ServiceName=service, VpcEndpointType="Gateway",
                                 RouteTableIds=[rt],
                                 TagSpecifications=_tagspec("vpc-endpoint", ctx.unique_name("sim2real-ecsdeploy-vpce-")))
    ep_id = ep["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[ep_id]), f"vpce {ep_id}"))

    routes = _poll(lambda: ec2.describe_route_tables(RouteTableIds=[rt])["RouteTables"][0]["Routes"],
                   lambda rs: any(r.get("GatewayId") == ep_id for r in rs), timeout_s=120.0,
                   interval_s=3.0, description=f"route table {rt} shows the endpoint route")
    ep_routes = [(r.get("DestinationPrefixListId"), r.get("DestinationCidrBlock")) for r in routes
                 if r.get("GatewayId") == ep_id]
    assert ep_routes == [(pl, None)], (
        f"the endpoint route's destination is the S3 prefix list {pl!r}, not a CIDR; got {ep_routes!r}")
    defaults = [r for r in routes if r.get("DestinationCidrBlock") == "0.0.0.0/0"]
    assert defaults == [], f"a gateway endpoint adds no default route; got {defaults!r}"

    here = ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["VpcEndpoints"]
    there = ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-id", "Values": [sibling]}])["VpcEndpoints"]
    assert [e["VpcEndpointId"] for e in here] == [ep_id] and there == [], (
        f"the vpc-id filter must count 1 here and 0 in the sibling; got "
        f"{[e['VpcEndpointId'] for e in here]!r} / {[e['VpcEndpointId'] for e in there]!r}")
    assert (here[0]["VpcEndpointType"], here[0]["RouteTableIds"]) == ("Gateway", [rt]), (
        f"endpoint type/route tables {here[0]['VpcEndpointType']!r}/{here[0]['RouteTableIds']!r}")


# ===== helpers =====
def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return it (AssertionError on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _teardown(fn, what: str, *, timeout_s: float = 600.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, then raise.

    A NotFound counts as done. Anything else, or a dependency that never drains, raises, so the
    runner records the failure in cleanup_detail.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "DeleteConflict", "ClusterContainsServicesException",
                                 "ClusterContainsTasksException", "UpdateInProgressException")
            if not retryable or time.monotonic() > deadline:
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc
        time.sleep(10.0)


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE: an id-only EC2 resource is found for cleanup by its tag only."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "ecsdeploy"}, {"Key": "Name", "Value": name}]}]


def _vpc(ctx, ec2, cidr: str) -> str:
    """A tagged VPC of our own, deleted last (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-ecsdeploy-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _azs(ec2, n: int) -> list[str]:
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= n, f"the region must offer {n} availability zones; got {zones!r}"
    return zones[:n]


def _isolated_subnet(ctx, ec2, vpc: str, cidr: str, az: str) -> tuple[str, str]:
    """A PRIVATE_ISOLATED subnet as CDK builds one: its own route table, no default route."""
    name = ctx.unique_name("sim2real-ecsdeploy-sn-")
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                               TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=subnet), f"subnet {subnet}"))
    rt = ec2.create_route_table(VpcId=vpc, TagSpecifications=_tagspec("route-table", name))
    rt_id = rt["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_route_table(RouteTableId=rt_id),
                                     f"route table {rt_id}"))
    assoc = ec2.associate_route_table(RouteTableId=rt_id, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc),
                                     f"association {assoc}"))
    return subnet, rt_id


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
