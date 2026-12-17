"""gateway-endpoint-naming-another-vpcs-route-table-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-endpoint-naming-another-vpcs-route-table-rejected"
GROUP = "vpc-endpoints"
SERVICES = ["ec2"]


def _shaped(value, prefix: str) -> str:
    """``value`` when it has the documented ``<prefix>-<hex>`` id form; raises otherwise."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value), (
        f"expected a {prefix}- id, got {value!r}"
    )
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _endpoints(ec2, vpc_id: str) -> list[dict]:
    pages = ec2.get_paginator("describe_vpc_endpoints").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )
    return [ep for page in pages for ep in page["VpcEndpoints"] if ep["State"] != "deleted"]


def _delete_endpoints_in(ec2, vpc_id: str, budget_s: float = 90.0) -> None:
    """Delete every endpoint in the check's own VPC and wait until none is left."""
    ids = [ep["VpcEndpointId"] for ep in _endpoints(ec2, vpc_id)]
    if ids:
        resp = ec2.delete_vpc_endpoints(VpcEndpointIds=ids)
        bad = resp.get("Unsuccessful") or []
        assert not bad, f"DeleteVpcEndpoints refused {len(bad)} endpoint(s): {bad!r}"
    deadline = time.monotonic() + budget_s
    while _endpoints(ec2, vpc_id):
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoints still in the VPC after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateVpcEndpoint refuses with InvalidParameter a Gateway endpoint whose RouteTableIds names a
    route table of a different VPC, leaving neither VPC with an endpoint; the same request naming
    the endpoint VPC's own route table succeeds.

    Reference: https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-s3.html
    """
    ec2 = ctx.client("ec2")

    def spec(kind: str) -> list[dict]:
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]

    vpcs = {}
    tables = {}
    for label, cidr in (("home", "10.73.0.0/16"), ("other", "10.74.0.0/16")):
        vid = _shaped(ec2.create_vpc(CidrBlock=cidr, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"], "vpc")
        ctx.on_cleanup(_teardown(lambda v=vid: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
        rid = _shaped(ec2.create_route_table(VpcId=vid, TagSpecifications=spec("route-table"))[
            "RouteTable"]["RouteTableId"], "rtb")
        ctx.on_cleanup(_teardown(lambda r=rid: ec2.delete_route_table(RouteTableId=r),
                                 "InvalidRouteTableID.NotFound"))
        # Registered before any endpoint create: one the refused call wrongly made is removed too.
        ctx.on_cleanup(lambda v=vid: _delete_endpoints_in(ec2, v))
        vpcs[label], tables[label] = vid, rid
    assert vpcs["home"] != vpcs["other"], f"both VPCs were answered as {vpcs['home']!r}"
    assert tables["home"] != tables["other"], f"both route tables were answered as {tables['home']!r}"

    service = f"com.amazonaws.{ctx.region}.s3"

    def create(route_table: str):
        return ec2.create_vpc_endpoint(
            VpcId=vpcs["home"],
            ServiceName=service,
            VpcEndpointType="Gateway",
            RouteTableIds=[route_table],
            TagSpecifications=spec("vpc-endpoint"),
        )

    got = _refusal(lambda: create(tables["other"]))
    assert got == ("InvalidParameter", f"{tables['other']} is not in {vpcs['home']}"), (
        f"a Gateway endpoint naming another VPC's route table answered {got!r}"
    )
    for label in ("home", "other"):
        present = _endpoints(ec2, vpcs[label])
        assert present == [], f"the refused request left {len(present)} endpoint(s) in the {label} VPC"
    other_routes = ec2.describe_route_tables(RouteTableIds=[tables["other"]])["RouteTables"][0]["Routes"]
    assert [r.get("GatewayId") for r in other_routes] == ["local"], (
        f"the other VPC's route table gained routes: {[r.get('GatewayId') for r in other_routes]!r}"
    )

    endpoint = create(tables["home"])["VpcEndpoint"]
    endpoint_id = _shaped(endpoint["VpcEndpointId"], "vpce")
    assert endpoint["RouteTableIds"] == [tables["home"]], (
        f"the control endpoint lists route tables {endpoint['RouteTableIds']!r}"
    )
    listed = [ep["VpcEndpointId"] for ep in _endpoints(ec2, vpcs["home"])]
    assert listed == [endpoint_id], (
        f"DescribeVpcEndpoints lists {len(listed)} endpoint(s) in the home VPC, expected the control"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
