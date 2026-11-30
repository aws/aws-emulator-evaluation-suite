"""gateway-endpoint-for-interface-only-service-rejected-with-control."""
from __future__ import annotations

import ipaddress
import time

from behavioral_harness import tags

CHECK = "gateway-endpoint-for-interface-only-service-rejected-with-control"
GROUP = "vpc-endpoint"
SERVICES = ["ec2", "lambda", "s3", "sqs"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Gateway endpoint requested for a service whose catalogue offers only Interface endpoints is
    refused InvalidParameter with the exact mismatch message, leaves no endpoint or route behind, and
    the identical request for a service that does offer Gateway (S3) succeeds.
    """
    ec2 = ctx.client("ec2")
    vpc_id, cidr = _own_vpc(ctx)
    net = _isolated_subnet(ctx, vpc_id, cidr)

    got = _error(
        lambda: ec2.create_vpc_endpoint(
            VpcId=vpc_id, ServiceName=f"com.amazonaws.{ctx.region}.sqs",
            VpcEndpointType="Gateway", RouteTableIds=[net["route_table"]],
        )
    )
    expected = (
        "InvalidParameter",
        "Endpoint type (Gateway) does not match available service types ([Interface]).",
    )
    assert got == expected, (
        f"requesting a Gateway endpoint for SQS returned {got!r}, expected {expected!r}"
    )

    # the effect is absent: no endpoint and no route came out of the refusal
    assert _endpoints_in(ctx, vpc_id, net["route_table"]) == [], (
        f"the refused request left endpoints on the route table: "
        f"{_endpoints_in(ctx, vpc_id, net['route_table'])!r}"
    )
    routes = _routes(ctx, net["route_table"])
    assert routes == [{"DestinationCidrBlock": cidr, "GatewayId": "local"}], (
        f"the refused request left routes {routes!r}; the table must still hold only the local route"
    )

    # positive control: the same request for a service that DOES offer Gateway endpoints succeeds
    created = _endpoint(
        ctx, VpcId=vpc_id, ServiceName=f"com.amazonaws.{ctx.region}.s3",
        VpcEndpointType="Gateway", RouteTableIds=[net["route_table"]],
    )
    assert created["State"] == "available", (
        f"the S3 control endpoint is {created['State']!r}; if it had also been refused the assertion "
        f"above would be about the VPC or the route table, not about the service's endpoint types"
    )
    assert _endpoints_in(ctx, vpc_id, net["route_table"]) == [created["VpcEndpointId"]], (
        f"the route table reports endpoints "
        f"{_endpoints_in(ctx, vpc_id, net['route_table'])!r}, expected only the S3 control"
    )


# ===== helpers =====
def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises when the call SUCCEEDS, which is the strongest possible
    signal — the target accepted input real AWS rejects — and must not read like a code mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it")


def _endpoints_in(ctx, vpc_id: str, route_table: str) -> list[str]:
    """PAGINATED ids of every endpoint in the VPC that names *route_table*."""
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


def _teardown_delete(fn) -> None:
    """Run one cleanup delete: return on the resource's own not-found code, raise the rest."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        if "NotFound" in exc.response["Error"]["Code"]:
            return
        raise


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
    cidr = "10.83.0.0/16"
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
    ctx.on_cleanup(lambda: _teardown_delete(lambda: ec2.delete_route_table(RouteTableId=table)))
    association = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(
        lambda: _teardown_delete(lambda: ec2.disassociate_route_table(AssociationId=association))
    )
    return {"vpc": vpc_id, "cidr": vpc_cidr, "subnet": subnet, "route_table": table}


def _delete_subnet(ctx, subnet: str) -> None:
    """Bounded retry, because a VPC-endpoint ENI is released asynchronously after the endpoint goes."""
    from botocore.exceptions import ClientError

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


def _security_group(ctx, vpc_id: str, cidr: str) -> str:
    ec2 = ctx.client("ec2")
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-scn-sg-"), Description="sim2real scenario carve",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": "api-and-observability"}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _teardown_delete(lambda: ec2.delete_security_group(GroupId=group)))
    ec2.authorize_security_group_ingress(
        GroupId=group,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                        "IpRanges": [{"CidrIp": cidr}]}],
    )
    return group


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
    _teardown_delete(lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id]))
    deadline = time.monotonic() + 300.0
    while time.monotonic() < deadline:
        try:
            found = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
        except ClientError as exc:
            # DescribeVpcEndpoints RAISES for a fully deleted id rather than returning an empty list.
            if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
                return
            raise
        if not found or found[0]["State"] == "deleted":
            return
        time.sleep(5)
    raise AssertionError(f"endpoint {endpoint_id} did not reach 'deleted' within 300s")


def _describe_endpoint(ctx, endpoint_id: str) -> dict:
    return ctx.client("ec2").describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]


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
