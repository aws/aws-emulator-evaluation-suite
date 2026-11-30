"""second-s3-gateway-endpoint-on-same-route-table-rejected."""

from __future__ import annotations

import time
import sys


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "second-s3-gateway-endpoint-on-same-route-table-rejected"
GROUP = "error-propagation"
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


def _err_code_and_message(fn):
    """The (code, message) a ClientError carries when fn() raises.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel.
    """
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


#: An error code meaning the target is already gone. A teardown that finds nothing to do has
#: succeeded, and treating it as a leak would make every check that deletes its own resources on
#: the happy path look like it leaked.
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
    ctx.on_cleanup(lambda: _teardown(
        lambda: ec2.delete_subnet(SubnetId=sub["SubnetId"])))
    main = [r["RouteTableId"] for r in ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["RouteTables"]
        if any(a.get("Main") for a in r.get("Associations") or [])]
    return {"vpc": vpc_id, "subnet": sub, "main_rtb": main[0] if main else ""}


def _s3_prefix_list(ctx, service_name):
    """The managed prefix list id backing *service_name* (e.g. ``com.amazonaws.<region>.s3``)."""
    ec2 = ctx.client("ec2")
    for page in ec2.get_paginator("describe_prefix_lists").paginate():
        for entry in page["PrefixLists"]:
            if entry["PrefixListName"] == service_name:
                return entry["PrefixListId"]
    raise AssertionError(f"no managed prefix list named {service_name!r} exists in {ctx.region!r}")


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second S3 Gateway endpoint on a route table that already has one is rejected
    RouteAlreadyExists, naming the prefix-list route, not the endpoint. A CreateVpcEndpoint
    naming that table plus an unrelated clean one fails the same way, leaving the clean table bare."""
    ec2 = ctx.client("ec2")
    est = _own_vpc(ctx, "10.85.0.0/16", "10.85.1.0/24")
    rtb = est["main_rtb"]
    assert rtb, f"the new VPC {est['vpc']} has no main route table: {est!r}"
    service_name = f"com.amazonaws.{ctx.region}.s3"
    prefix_list = _s3_prefix_list(ctx, service_name)

    first = ec2.create_vpc_endpoint(
        VpcId=est["vpc"], ServiceName=service_name, VpcEndpointType="Gateway",
        RouteTableIds=[rtb],
        TagSpecifications=[{"ResourceType": "vpc-endpoint",
                            "Tags": _tags_kv()}])["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[first])))
    # Positive control, and it comes FIRST: the same call on the same route table is what succeeds,
    # so the rejection below cannot be a target that simply refuses gateway endpoints.
    assert first.startswith("vpce-"), (
        f"the first CreateVpcEndpoint returned {first!r}, expected a vpce- id"
    )

    code, message = _err_code_and_message(lambda: ec2.create_vpc_endpoint(
        VpcId=est["vpc"], ServiceName=service_name, VpcEndpointType="Gateway",
        RouteTableIds=[rtb]))
    assert code == "RouteAlreadyExists", (
        f"a second S3 Gateway endpoint on the same route table must fail RouteAlreadyExists, got "
        f"{code!r} — the conflict is over the prefix-list route, not over the endpoint"
    )
    assert message == (
        f"route table {rtb} already has a route with destination-prefix-list-id {prefix_list}"
    ), (
        f"RouteAlreadyExists must name the conflicting route table {rtb!r} and prefix list "
        f"{prefix_list!r}, got message {message!r}"
    )

    # The effect is absent: the rejected create left no endpoint behind.
    endpoints = [e["VpcEndpointId"] for e in ec2.describe_vpc_endpoints(
        Filters=[{"Name": "vpc-id", "Values": [est["vpc"]]}])["VpcEndpoints"]
        if e["State"] not in ("deleted", "deleting")]
    assert endpoints == [first], (
        f"the VPC holds endpoints {endpoints!r} after the rejected create, expected only {first!r}"
    )
    routes = [r for r in ec2.describe_route_tables(RouteTableIds=[rtb])["RouteTables"][0]["Routes"]
              if r.get("DestinationPrefixListId")]
    assert len(routes) == 1 and routes[0]["GatewayId"] == first, (
        f"the route table must still carry exactly one prefix-list route, pointing at {first!r}; "
        f"it holds {routes!r}"
    )

    # A DIFFERENT route table in the same VPC is not in conflict, which is what makes the rejection
    # about the route table rather than about the VPC or the service.
    other = ec2.create_route_table(VpcId=est["vpc"], TagSpecifications=[
        {"ResourceType": "route-table", "Tags": _tags_kv()}])["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_route_table(RouteTableId=other)))
    second = ec2.create_vpc_endpoint(
        VpcId=est["vpc"], ServiceName=service_name, VpcEndpointType="Gateway",
        RouteTableIds=[other])["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[second])))
    assert second != first, (
        f"the second endpoint on a distinct route table must be a new object, got {second!r}"
    )

    # A single CreateVpcEndpoint naming the CONFLICTING table alongside an unrelated, clean third
    # table is rejected as a whole: the request is not "apply what you can", and the clean table's
    # routes must come back untouched rather than carrying a half-applied route.
    third = ec2.create_route_table(VpcId=est["vpc"], TagSpecifications=[
        {"ResourceType": "route-table", "Tags": _tags_kv()}])["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_route_table(RouteTableId=third)))
    code2, message2 = _err_code_and_message(lambda: ec2.create_vpc_endpoint(
        VpcId=est["vpc"], ServiceName=service_name, VpcEndpointType="Gateway",
        RouteTableIds=[rtb, third]))
    assert code2 == "RouteAlreadyExists", (
        f"CreateVpcEndpoint naming a conflicting table alongside a clean one must still fail "
        f"RouteAlreadyExists, got {code2!r}"
    )
    assert message2 == (
        f"route table {rtb} already has a route with destination-prefix-list-id {prefix_list}"
    ), (
        f"the mixed-table rejection must name the same conflicting route table {rtb!r} and prefix "
        f"list {prefix_list!r}, got message {message2!r}"
    )
    third_routes = [r for r in ec2.describe_route_tables(RouteTableIds=[third])["RouteTables"][0][
        "Routes"] if r.get("DestinationPrefixListId")]
    assert third_routes == [], (
        f"the clean table {third!r} must carry no prefix-list route after the rejected mixed-table "
        f"create; it holds {third_routes!r}"
    )
    endpoints_after = [e["VpcEndpointId"] for e in ec2.describe_vpc_endpoints(
        Filters=[{"Name": "vpc-id", "Values": [est["vpc"]]}])["VpcEndpoints"]
        if e["State"] not in ("deleted", "deleting")]
    assert sorted(endpoints_after) == sorted([first, second]), (
        f"the rejected mixed-table create must leave no new endpoint behind; the VPC holds "
        f"{endpoints_after!r}, expected only {[first, second]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
