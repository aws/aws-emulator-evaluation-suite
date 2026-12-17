"""interface-vpc-endpoint-with-route-table-ids-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "interface-vpc-endpoint-with-route-table-ids-rejected"
GROUP = "vpc-endpoints"
SERVICES = ["ec2"]


def _gone_unless(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_endpoint(ec2, endpoint_id: str) -> None:
    """Delete one endpoint and wait until it reads deleted, so the VPC can go after it."""
    out = ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    failed = [u for u in out.get("Unsuccessful", [])
              if u["Error"]["Code"] != "InvalidVpcEndpointId.NotFound"]
    if failed:
        raise AssertionError(f"endpoint delete was refused: {failed!r}")
    deadline = time.monotonic() + 240.0
    while True:
        try:
            rows = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
                return
            raise
        if not rows or rows[0]["State"].lower() == "deleted":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint still {rows[0]['State']!r} after its delete")
        time.sleep(2.0)


def _endpoints_in(ec2, vpc_id: str) -> list:
    rows = []
    for page in ec2.get_paginator("describe_vpc_endpoints").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    ):
        rows.extend(r for r in page["VpcEndpoints"] if r["State"].lower() != "deleted")
    return rows


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RouteTableIds belongs to gateway endpoints: a gateway endpoint given a route table installs
    its prefix-list route there, while an interface endpoint given the same table is refused.
    """
    ec2 = ctx.client("ec2")
    label = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.0.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": label}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_unless(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"

    rt_id = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "route-table", "Tags": label}]
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_gone_unless(
        lambda: ec2.delete_route_table(RouteTableId=rt_id), "InvalidRouteTableID.NotFound"
    ))
    assert re.fullmatch(r"rtb-[0-9a-f]{8,17}", rt_id), f"CreateRouteTable returned RouteTableId {rt_id!r}"

    # A new route table can read as unknown to the endpoint service for a moment.
    for attempt in range(8):
        try:
            gateway = ec2.create_vpc_endpoint(
                VpcEndpointType="Gateway", VpcId=vpc_id,
                ServiceName=f"com.amazonaws.{ctx.region}.s3", RouteTableIds=[rt_id],
                TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": label}],
            )["VpcEndpoint"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRouteTableId.NotFound" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 16.0))
    gateway_id = gateway["VpcEndpointId"]
    ctx.on_cleanup(lambda: _remove_endpoint(ec2, gateway_id))
    assert re.fullmatch(r"vpce-[0-9a-f]{8,17}", gateway_id), (
        f"CreateVpcEndpoint returned VpcEndpointId {gateway_id!r}"
    )

    deadline = time.monotonic() + 120.0
    while True:
        routes = ec2.describe_route_tables(RouteTableIds=[rt_id])["RouteTables"][0]["Routes"]
        via_gateway = [r for r in routes if r.get("GatewayId") == gateway_id]
        if via_gateway:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"no route through the gateway endpoint appeared: {routes!r}")
        time.sleep(2.0)
    assert via_gateway[0].get("DestinationPrefixListId", "").startswith("pl-"), (
        f"the gateway endpoint route targets {via_gateway[0]!r}, not a prefix list"
    )

    try:
        made = ec2.create_vpc_endpoint(
            VpcEndpointType="Interface", VpcId=vpc_id,
            ServiceName=f"com.amazonaws.{ctx.region}.sts", RouteTableIds=[rt_id],
            PrivateDnsEnabled=False,
            TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": label}],
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        stray_id = made["VpcEndpoint"]["VpcEndpointId"]
        ctx.on_cleanup(lambda: _remove_endpoint(ec2, stray_id))
        raise AssertionError(f"an interface endpoint with RouteTableIds was accepted: {made['VpcEndpoint']!r}")
    expected = ("InvalidParameter", "Route table IDs are only supported for Gateway type VPC Endpoint.")
    assert got == expected, f"interface endpoint with a route table: expected {expected!r}, got {got!r}"

    present = {(e["VpcEndpointId"], e["VpcEndpointType"]) for e in _endpoints_in(ec2, vpc_id)}
    assert present == {(gateway_id, "Gateway")}, (
        f"the VPC should hold only the gateway endpoint after the refusal; it holds {sorted(t for _, t in present)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
