"""gateway-endpoint-route-from-modify-converges-asynchronously."""

from __future__ import annotations

import time
import sys


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "gateway-endpoint-route-from-modify-converges-asynchronously"
GROUP = "wait-mechanism"
SERVICES = ['ec2', 'lambda', 's3']


_XSVC_PREFIX = "sim2real-xsvc-"


def _tags_kv():
    return [{"Key": "sim2real", "Value": "streaming-and-iot"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _xname(ctx, kind):
    """A unique, prefix-findable resource name: sim2real-xsvc-<kind>-<uuid>."""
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
#: succeeded, and reporting it as a failure would make every check that deletes its own resources on the
#: happy path look like it leaked.
_ABSENT_CODES = ("NotFound", "NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException")


def _swallow(fn, what):
    """Run a teardown step. A failure raises, so the runner records it in cleanup_detail.

    `ctx.on_cleanup` discards teardown exceptions unconditionally, so a delete that fails is
    otherwise invisible — the check passes and the resource bills.
    """
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(code.endswith(a) or code == a for a in _ABSENT_CODES):
            return
        teardown_code = exc.response.get("Error", {}).get("Code", "")
        if (
            not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(f"{what}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc


def _default_vpc(ctx):
    """The account's shared network, its subnets and its main route table.

    The shared network is used deliberately wherever a check needs a VPC it must not delete: a
    Lambda-managed ENI holds a subnet for 35-40 minutes after `delete_function`, so a check that
    creates its own VPC around one leaves a subnet spinning in a cleanup net. Nothing here mutates
    the shared network beyond resources this check also deletes.
    """
    ec2 = ctx.client("ec2")
    vpcs = [v for v in ec2.describe_vpcs(
        Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]]
    assert len(vpcs) == 1, f"expected exactly one shared network, describe_vpcs returned {vpcs!r}"
    vpc_id = vpcs[0]["VpcId"]
    subnets = sorted(s["SubnetId"] for s in ec2.describe_subnets(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "subnet-id", "Values": ctx.network().subnet_ids}])["Subnets"])
    assert subnets, f"the shared network {vpc_id} has no subnets: {subnets!r}"
    rtbs = [r["RouteTableId"] for r in ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["RouteTables"]
        if any(a.get("Main") for a in r.get("Associations") or [])]
    assert len(rtbs) == 1, f"expected one main route table in {vpc_id}, got {rtbs!r}"
    return {"vpc": vpc_id, "subnets": subnets, "main_rtb": rtbs[0]}


def _own_vpc(ctx, cidr, subnet_cidr):
    """A throwaway VPC + subnet with an AZ DERIVED from what the region offers, plus cleanup.

    Never a hardcoded AZ: AZ names are per-account aliases for different physical zones, so the one
    that worked here is a different zone in the next account.
    """
    ec2 = ctx.client("ec2")
    spec = [{"ResourceType": "vpc", "Tags": _tags_kv()}]
    vpc_id = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _swallow(lambda: ec2.delete_vpc(VpcId=vpc_id), f"delete vpc {vpc_id}"))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, f"no available AZ in {ctx.region}; describe_availability_zones returned {zones!r}"
    sub = ec2.create_subnet(VpcId=vpc_id, CidrBlock=subnet_cidr, AvailabilityZone=zones[0],
                            TagSpecifications=[{"ResourceType": "subnet",
                                                "Tags": _tags_kv()}])["Subnet"]
    ctx.on_cleanup(lambda: _swallow(
        lambda: ec2.delete_subnet(SubnetId=sub["SubnetId"]), f"delete subnet {sub['SubnetId']}"))
    main = [r["RouteTableId"] for r in ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["RouteTables"]
        if any(a.get("Main") for a in r.get("Associations") or [])]
    return {"vpc": vpc_id, "subnet": sub, "main_rtb": main[0] if main else ""}


#: Route convergence takes ~20s in both directions. 180s is a deadline, not a wait.
_ROUTE_CONVERGENCE_DEADLINE_S = 180.0


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ModifyVpcEndpoint returns a bare Return=true; the route-table association and the prefix-list
    route it adds (and later withdraws) converge asynchronously.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyVpcEndpoint.html
    """
    ec2 = ctx.client("ec2")
    est = _own_vpc(ctx, "10.86.0.0/16", "10.86.1.0/24")
    rtb = est["main_rtb"]
    assert rtb, f"the new VPC {est['vpc']} has no main route table: {est!r}"

    def pl_routes():
        return [r for r in ec2.describe_route_tables(
            RouteTableIds=[rtb])["RouteTables"][0]["Routes"] if r.get("DestinationPrefixListId")]

    endpoint = ec2.create_vpc_endpoint(
        VpcId=est["vpc"], ServiceName=f"com.amazonaws.{ctx.region}.s3",
        VpcEndpointType="Gateway",
        TagSpecifications=[{"ResourceType": "vpc-endpoint",
                            "Tags": _tags_kv()}])["VpcEndpoint"]
    endpoint_id = endpoint["VpcEndpointId"]
    ctx.on_cleanup(lambda: _swallow(lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id]),
                                    f"delete vpc endpoint {endpoint_id}"))

    # An omission stays an omission: no RouteTableIds were sent, so none come back and no route is
    # written. An endpoint associated with nothing routes nothing, however available it reports.
    assert endpoint["RouteTableIds"] == [], (
        f"an endpoint created with no RouteTableIds reports {endpoint['RouteTableIds']!r}, expected "
        f"an empty list"
    )
    assert endpoint["State"] == "available", (
        f"a Gateway endpoint with no association still reports State {endpoint['State']!r}, "
        f"expected 'available' — availability is not reachability"
    )
    assert pl_routes() == [], (
        f"no route may exist before any route table is associated; the table holds {pl_routes()!r}"
    )

    modified = ec2.modify_vpc_endpoint(VpcEndpointId=endpoint_id, AddRouteTableIds=[rtb])
    assert modified["Return"] is True, (
        f"ModifyVpcEndpoint reported Return={modified.get('Return')!r}, expected True"
    )
    # The response carries no representation of what changed, so both effects below are polled.
    assert sorted(k for k in modified if k != "ResponseMetadata") == ["Return"], (
        f"ModifyVpcEndpoint answers with Return alone; it answered with keys "
        f"{sorted(k for k in modified if k != 'ResponseMetadata')!r}. A target that echoes the "
        f"modified endpoint invites a caller to trust a value the real API never sends"
    )
    # The association is not visible the instant the modify returns either: it converges in a few
    # seconds, the route in ~20s.
    described = _poll_until(
        lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0],
        lambda e: e.get("RouteTableIds") == [rtb], timeout_s=120.0, interval_s=3.0,
        description=f"the route-table association converged for {endpoint_id}")
    assert described["RouteTableIds"] == [rtb], (
        f"the endpoint reports RouteTableIds {described.get('RouteTableIds')!r}, expected {[rtb]!r}"
    )
    assert described["State"] == "available", (
        f"the endpoint reports State {described['State']!r} after the association; ModifyVpcEndpoint "
        f"does not move a Gateway endpoint out of 'available'"
    )
    # The route converges separately, and later; a single look here is the race under test.
    routes = _poll_until(pl_routes, lambda rs: len(rs) == 1,
                         timeout_s=_ROUTE_CONVERGENCE_DEADLINE_S, interval_s=5.0,
                         description=f"prefix-list route installed for {endpoint_id} by modify")
    assert routes[0]["GatewayId"] == endpoint_id, (
        f"the converged route points at {routes[0]['GatewayId']!r}, expected {endpoint_id!r}"
    )
    assert routes[0]["Origin"] == "CreateRoute" and routes[0]["State"] == "active", (
        f"the route reached through the modify path must be indistinguishable from the create-time "
        f"one once it converges; it reads {routes[0]!r}"
    )

    # And the reverse direction converges too, so the association is the cause and not a coincidence.
    ec2.modify_vpc_endpoint(VpcEndpointId=endpoint_id, RemoveRouteTableIds=[rtb])
    left = _poll_until(pl_routes, lambda rs: rs == [],
                       timeout_s=_ROUTE_CONVERGENCE_DEADLINE_S, interval_s=5.0,
                       description=f"prefix-list route withdrawn for {endpoint_id}")
    assert left == [], f"the route survived the disassociation: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
