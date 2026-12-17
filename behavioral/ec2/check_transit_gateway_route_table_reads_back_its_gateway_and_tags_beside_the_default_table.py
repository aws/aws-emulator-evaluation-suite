"""transit-gateway-route-table-reads-back-its-gateway-and-tags-beside-the-default-table."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-route-table-reads-back-its-gateway-and-tags-beside-the-default-table"
GROUP = "relation"
SERVICES = ["ec2"]


def _wait(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _tables_of(ec2, tgw_id: str) -> dict[str, dict]:
    """The gateway's route tables that are not deleted, keyed by id, across every page."""
    out: dict[str, dict] = {}
    pages = ec2.get_paginator("describe_transit_gateway_route_tables").paginate(
        Filters=[{"Name": "transit-gateway-id", "Values": [tgw_id]}])
    for page in pages:
        for rt in page["TransitGatewayRouteTables"]:
            if rt["State"] != "deleted":
                out[rt["TransitGatewayRouteTableId"]] = rt
    return out


def _table_state(ec2, rt_id: str) -> str:
    try:
        found = ec2.describe_transit_gateway_route_tables(
            TransitGatewayRouteTableIds=[rt_id])["TransitGatewayRouteTables"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidRouteTableID.NotFound":
            return "absent"
        raise
    return found[0]["State"] if found else "absent"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A route table created on a transit gateway reads back with that gateway's id, the tags it was
    created with and both default flags false, while the gateway's own default table carries both
    flags; deleting the created table leaves only the default one on the gateway.
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-tgwrt-")

    tgw_id = ec2.create_transit_gateway(
        Description=marker,
        Options={"DefaultRouteTableAssociation": "enable", "DefaultRouteTablePropagation": "enable"},
        TagSpecifications=[{"ResourceType": "transit-gateway", "Tags": [
            {"Key": "Name", "Value": marker}, {"Key": "sim2real", "Value": marker}]}],
    )["TransitGateway"]["TransitGatewayId"]

    def _drop_tgw(tid=tgw_id):
        try:
            ec2.delete_transit_gateway(TransitGatewayId=tid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidTransitGatewayID.NotFound":
                raise

    ctx.on_cleanup(_drop_tgw)
    assert re.fullmatch(r"tgw-[0-9a-f]{8,17}", tgw_id), f"transit gateway id has shape {tgw_id!r}"
    gateway = _wait(
        lambda: ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"][0],
        lambda g: g["State"] == "available", "transit gateway available", 600)
    default_id = gateway["Options"]["AssociationDefaultRouteTableId"]
    assert re.fullmatch(r"tgw-rtb-[0-9a-f]{8,17}", default_id), f"default table id {default_id!r}"
    assert gateway["Options"]["PropagationDefaultRouteTableId"] == default_id, (
        "the gateway names different association and propagation default tables"
    )

    wanted = {"Name": f"{marker}-rt", "sim2real": marker, "tier": "edge"}
    created = ec2.create_transit_gateway_route_table(
        TransitGatewayId=tgw_id,
        TagSpecifications=[{"ResourceType": "transit-gateway-route-table",
                            "Tags": [{"Key": k, "Value": v} for k, v in wanted.items()]}],
    )["TransitGatewayRouteTable"]
    rt_id = created["TransitGatewayRouteTableId"]

    def _drop_rt(rid=rt_id):
        if _table_state(ec2, rid) not in ("deleted", "absent"):
            try:
                ec2.delete_transit_gateway_route_table(TransitGatewayRouteTableId=rid)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidRouteTableID.NotFound":
                    raise
        _wait(lambda: _table_state(ec2, rid), lambda s: s in ("deleted", "absent"),
              "route table deleted", 300)

    ctx.on_cleanup(_drop_rt)
    assert re.fullmatch(r"tgw-rtb-[0-9a-f]{8,17}", rt_id), f"route table id has shape {rt_id!r}"
    assert rt_id != default_id, "the created table reused the gateway's default table id"

    tables = _wait(lambda: _tables_of(ec2, tgw_id),
                   lambda t: rt_id in t and t[rt_id]["State"] == "available",
                   "created route table available", 300)
    assert set(tables) == {default_id, rt_id}, f"the gateway lists {len(tables)} tables, expected 2"

    mine = tables[rt_id]
    assert mine["TransitGatewayId"] == tgw_id, "the created table names another transit gateway"
    got_tags = {t["Key"]: t["Value"] for t in mine.get("Tags", [])}
    assert got_tags == wanted, f"the created table reads back tags {sorted(got_tags)!r}"
    assert (mine["DefaultAssociationRouteTable"], mine["DefaultPropagationRouteTable"]) == (
        False, False), "the created table reads back as a default table"

    default = tables[default_id]
    assert default["TransitGatewayId"] == tgw_id, "the default table names another transit gateway"
    assert (default["DefaultAssociationRouteTable"], default["DefaultPropagationRouteTable"]) == (
        True, True), "the gateway's default table does not read back as the default"
    assert not any(t["Key"] == "tier" for t in default.get("Tags", [])), (
        "the created table's tags reached the default table"
    )

    by_tag = ec2.describe_transit_gateway_route_tables(
        Filters=[{"Name": "tag:tier", "Values": ["edge"]},
                 {"Name": "transit-gateway-id", "Values": [tgw_id]}])["TransitGatewayRouteTables"]
    assert [t["TransitGatewayRouteTableId"] for t in by_tag] == [rt_id], (
        f"a tag filter on the gateway matched {len(by_tag)} tables, expected the created one"
    )

    _drop_rt()
    remaining = _wait(lambda: _tables_of(ec2, tgw_id), lambda t: rt_id not in t,
                      "created table gone from the gateway", 120)
    assert set(remaining) == {default_id}, f"after the delete the gateway lists {len(remaining)} tables"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
