"""duplicate-gateway-endpoint-on-route-table-rejected-with-control."""
from __future__ import annotations

import ipaddress
import time

from behavioral_harness import tags

CHECK = "duplicate-gateway-endpoint-on-route-table-rejected-with-control"
GROUP = "vpc-endpoint"
SERVICES = ["ec2", "lambda", "s3", "sqs"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Naming a route table that already carries a Gateway endpoint's prefix-list route together with a
    clean table in one CreateVpcEndpoint call rejects the whole call RouteAlreadyExists, leaving the
    clean table's route unapplied; the same clean table alone then accepts the identical request.
    """
    ec2 = ctx.client("ec2")
    vpc_id, cidr = _own_vpc(ctx)
    net = _isolated_subnet(ctx, vpc_id, cidr)
    clean_table = ec2.create_route_table(
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "route-table",
                            "Tags": [{"Key": "sim2real", "Value": "api-and-observability"}]}],
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=clean_table),
                             "InvalidRouteTableID.NotFound"))

    service_name = f"com.amazonaws.{ctx.region}.s3"
    first = _endpoint(
        ctx, VpcId=vpc_id, ServiceName=service_name,
        VpcEndpointType="Gateway", RouteTableIds=[net["route_table"]],
    )
    prefix_list = _s3_prefix_list(ctx)

    # break exactly one thing: name the already-occupied table together with a clean one
    got = _error(
        lambda: ec2.create_vpc_endpoint(
            VpcId=vpc_id, ServiceName=service_name,
            VpcEndpointType="Gateway", RouteTableIds=[net["route_table"], clean_table],
        )
    )
    expected_message = (
        f"route table {net['route_table']} already has a route with destination-prefix-list-id "
        f"{prefix_list}"
    )
    assert got == ("RouteAlreadyExists", expected_message), (
        f"a CreateVpcEndpoint naming the occupied table alongside a clean one returned {got!r}, "
        f"expected ('RouteAlreadyExists', {expected_message!r})"
    )

    # the effect is absent on the occupied table: still one endpoint, one route, unchanged
    owners = _endpoints_for(ctx, vpc_id, net["route_table"])
    assert owners == [first["VpcEndpointId"]], (
        f"the occupied route table reports endpoints {owners!r} after the refusal, expected only "
        f"[{first['VpcEndpointId']!r}]"
    )
    routes = [r for r in _routes(ctx, net["route_table"]) if "DestinationPrefixListId" in r]
    assert routes == [{"DestinationPrefixListId": prefix_list,
                       "GatewayId": first["VpcEndpointId"]}], (
        f"the occupied table's prefix-list routes are {routes!r}; the refused create must not have "
        f"added or repointed one"
    )

    # the effect is ALSO absent on the clean table: the rejection was atomic, not partially applied
    clean_owners = _endpoints_for(ctx, vpc_id, clean_table)
    assert clean_owners == [], (
        f"the clean table named alongside the occupied one reports endpoints {clean_owners!r} after "
        f"the whole call was refused, expected none"
    )
    clean_routes = [r for r in _routes(ctx, clean_table) if "DestinationPrefixListId" in r]
    assert clean_routes == [], (
        f"the clean table named alongside the occupied one carries prefix-list routes {clean_routes!r} "
        f"after the whole call was refused, expected none"
    )

    # twin: the identical request succeeds when the clean table is named on its own
    second = _endpoint(
        ctx, VpcId=vpc_id, ServiceName=service_name,
        VpcEndpointType="Gateway", RouteTableIds=[clean_table],
    )
    assert second["VpcEndpointId"] != first["VpcEndpointId"], (
        f"the twin returned the same endpoint id {second['VpcEndpointId']!r}; the clean table needs "
        f"its own endpoint, and reusing one would mean the refusal above was not about the occupied "
        f"table"
    )
    control_routes = _poll(
        lambda: [r for r in _routes(ctx, clean_table) if "DestinationPrefixListId" in r],
        lambda routes: routes != [],
        timeout_s=60.0, interval_s=3.0, description="the clean table's prefix-list route appearing",
    )
    assert control_routes == [{"DestinationPrefixListId": prefix_list,
                              "GatewayId": second["VpcEndpointId"]}], (
        f"the clean table's prefix-list routes are {control_routes!r}"
    )


# ===== helpers =====
def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean it is gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises when the call SUCCEEDS, which is the strongest possible
    signal and must not read like a code mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it")


def _error_code(fn) -> str:
    """The error code fn() raises. Raises when the call SUCCEEDS."""
    return _error(fn)[0]


def _endpoints_for(ctx, vpc_id: str, route_table: str) -> list[str]:
    """PAGINATED ids of every live endpoint in the VPC that names *route_table*."""
    found: list[str] = []
    for page in ctx.client("ec2").get_paginator("describe_vpc_endpoints").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    ):
        for endpoint in page["VpcEndpoints"]:
            if route_table in (endpoint.get("RouteTableIds") or []) and endpoint["State"] not in (
                "deleted", "deleting"
            ):
                found.append(endpoint["VpcEndpointId"])
    return found


def _routes(ctx, route_table: str) -> list[dict]:
    tables = ctx.client("ec2").describe_route_tables(RouteTableIds=[route_table])["RouteTables"]
    assert len(tables) == 1, f"DescribeRouteTables returned {len(tables)} tables for {route_table!r}"
    return [{k: v for k, v in route.items()
             if k in ("DestinationCidrBlock", "DestinationPrefixListId", "GatewayId", "NatGatewayId")}
            for route in tables[0]["Routes"]]


def _poll(probe, predicate, *, timeout_s=300.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _own_vpc(ctx) -> tuple[str, str]:
    """(vpc id, cidr) of a VPC this check creates. It has no internet gateway and no NAT gateway, so
    the subnet carved into it below is isolated by construction."""
    ec2 = ctx.client("ec2")
    cidr = "10.81.0.0/16"
    vpc_id = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[{"ResourceType": "vpc", "Tags": [
        {"Key": "Name", "Value": ctx.unique_name("sim2real-scn-vpc-")},
        {"Key": "sim2real", "Value": "api-and-observability"}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_vpc(ec2, vpc_id))
    # DNS hostnames as in a default VPC: an interface endpoint's private DNS needs them.
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    return vpc_id, cidr


def _delete_vpc(ec2, vpc_id: str, timeout_s: float = 300.0) -> None:
    """Teardown: DependencyViolation is retried every 2 s while endpoint routes drain; gone is done,
    anything else raises."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
        time.sleep(2)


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
    subnet out of the VPC's main table, and it is the one thing that makes the isolation a
    property of THIS subnet rather than of the account.

    No Lambda is ever attached to this subnet. Measured while authoring: a Lambda-managed ENI cannot be
    detached (OperationNotPermitted) or deleted while in use, Lambda releases it on its own schedule,
    and the subnet was still answering DependencyViolation after ten minutes of retries. So a
    VPC-attached function makes teardown non-terminating, and every network fact these checks need is
    observable without one.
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
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=table),
                             "InvalidRouteTableID.NotFound"))
    association = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=association),
                             "InvalidAssociationID.NotFound"))
    return {"vpc": vpc_id, "cidr": vpc_cidr, "subnet": subnet, "route_table": table}


def _delete_subnet(ctx, subnet: str) -> None:
    """Bounded retry: a VPC-endpoint ENI releases its subnet dependency asynchronously."""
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
            if code != "DependencyViolation" or time.monotonic() > deadline:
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
    try:
        ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
            return
        raise
    deadline = time.monotonic() + 300.0
    while True:
        try:
            found = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
                return
            raise
        if not found or found[0]["State"] == "deleted":
            return
        if time.monotonic() > deadline:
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
