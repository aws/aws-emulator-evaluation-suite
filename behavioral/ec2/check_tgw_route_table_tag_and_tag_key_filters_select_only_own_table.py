"""tgw-route-table-tag-and-tag-key-filters-select-only-own-table."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tgw-route-table-tag-and-tag-key-filters-select-only-own-table"
GROUP = "transit-gateway-filters"
SERVICES = ["ec2"]

_TGW_ID = re.compile(r"^tgw-[0-9a-f]{8,17}$")
_RTB_ID = re.compile(r"^tgw-rtb-[0-9a-f]{8,17}$")


def _wait_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return max(60.0, min(cap, (left if left is not None else cap) - 120.0))


def _poll(fn, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = fn()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}")
        time.sleep(2)


def _tgw_state(ec2, tgw_id: str) -> str:
    found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    return found[0]["State"] if found else "deleted"


def _rtb_state(ec2, rtb_id: str) -> str:
    try:
        found = ec2.describe_transit_gateway_route_tables(
            TransitGatewayRouteTableIds=[rtb_id])["TransitGatewayRouteTables"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidRouteTableID.NotFound":
            return "deleted"
        raise
    return found[0]["State"] if found else "deleted"


def _delete_tgw(ec2, tgw_id: str, budget_s: float) -> None:
    """Delete once it leaves pending, then wait until it reads deleted."""
    _poll(lambda: _tgw_state(ec2, tgw_id) != "pending", budget_s, f"{tgw_id} to leave pending")
    try:
        ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidTransitGatewayID.NotFound":
            raise
    _poll(lambda: _tgw_state(ec2, tgw_id) == "deleted", budget_s, f"{tgw_id} to be deleted")


def _delete_rtb(ec2, rtb_id: str, budget_s: float) -> None:
    """Delete once it leaves pending, then wait until it reads deleted."""
    _poll(lambda: _rtb_state(ec2, rtb_id) != "pending", budget_s, f"{rtb_id} to leave pending")
    try:
        ec2.delete_transit_gateway_route_table(TransitGatewayRouteTableId=rtb_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidRouteTableID.NotFound":
            raise
    _poll(lambda: _rtb_state(ec2, rtb_id) == "deleted", budget_s, f"{rtb_id} to be deleted")


def _matching(ec2, filters: list) -> list:
    pages = ec2.get_paginator("describe_transit_gateway_route_tables").paginate(Filters=filters)
    return sorted(t["TransitGatewayRouteTableId"] for page in pages
                  for t in page["TransitGatewayRouteTables"])


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeTransitGatewayRouteTables honours tag:<key> and tag-key filters: unused values match
    nothing, and the route table's own key and value each select exactly that table.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/tgw-route-tables.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-tgwflt-")
    key = ctx.unique_name("sim2real-rtkey-")
    value = ctx.unique_name("rtval-")
    unused_key = ctx.unique_name("sim2real-nokey-")
    unused_value = ctx.unique_name("noval-")

    nothing = _matching(ec2, [{"Name": "tag:Name", "Values": [unused_value]},
                              {"Name": "tag-key", "Values": [unused_key]}])
    assert nothing == [], f"filters on an unused Name value and key matched {nothing!r}"

    tgw = ec2.create_transit_gateway(
        Description=name,
        Options={"DefaultRouteTableAssociation": "disable",
                 "DefaultRouteTablePropagation": "disable"},
        TagSpecifications=[{"ResourceType": "transit-gateway",
                            "Tags": [{"Key": "sim2real", "Value": name},
                                     {"Key": "Name", "Value": name}]}],
    )["TransitGateway"]
    tgw_id = tgw["TransitGatewayId"]
    ctx.on_cleanup(lambda t=tgw_id: _delete_tgw(ec2, t, 480))
    assert _TGW_ID.match(tgw_id), f"CreateTransitGateway returned id {tgw_id!r}"

    _poll(lambda: _tgw_state(ec2, tgw_id) == "available", _wait_s(ctx, 600),
          "the transit gateway to become available")

    rtb = ec2.create_transit_gateway_route_table(
        TransitGatewayId=tgw_id,
        TagSpecifications=[{"ResourceType": "transit-gateway-route-table",
                            "Tags": [{"Key": "sim2real", "Value": name},
                                     {"Key": key, "Value": value}]}],
    )["TransitGatewayRouteTable"]
    rtb_id = rtb["TransitGatewayRouteTableId"]
    ctx.on_cleanup(lambda r=rtb_id: _delete_rtb(ec2, r, 240))
    assert _RTB_ID.match(rtb_id), f"CreateTransitGatewayRouteTable returned id {rtb_id!r}"

    _poll(lambda: _rtb_state(ec2, rtb_id) == "available", _wait_s(ctx, 300),
          "the route table to become available")

    by_value = _poll(lambda: _matching(ec2, [{"Name": f"tag:{key}", "Values": [value]}]),
                     _wait_s(ctx, 60), "the tag:<key> filter to match")
    assert by_value == [rtb_id], f"tag:<key>=<value> matched {len(by_value)} tables, expected 1"

    by_key = _poll(lambda: _matching(ec2, [{"Name": "tag-key", "Values": [key]}]),
                   _wait_s(ctx, 60), "the tag-key filter to match")
    assert by_key == [rtb_id], f"tag-key=<key> matched {len(by_key)} tables, expected 1"

    other_value = _matching(ec2, [{"Name": f"tag:{key}", "Values": [unused_value]}])
    assert other_value == [], f"tag:<key> with another value matched {len(other_value)} tables"

    both = _matching(ec2, [{"Name": f"tag:{key}", "Values": [value]},
                           {"Name": "tag-key", "Values": [unused_key]}])
    assert both == [], f"own tag ANDed with an unused tag-key matched {len(both)} tables"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
