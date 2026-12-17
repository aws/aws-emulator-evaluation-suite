"""associate-route-table-gateway-edge-already-associated-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-route-table-gateway-edge-already-associated-rejected"
GROUP = "route-table-association"
SERVICES = ["ec2"]

_NET = "10.73.0.0/16"
# Stands in for a captured id in a refusal message, so the message compares whole.
_RTB_ID = "<route-table-id>"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn, ids: dict[str, str]) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises, each captured id in ``ids`` replaced by
    its placeholder so the message compares whole; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        message = exc.response["Error"]["Message"]
        for captured, placeholder in ids.items():
            message = message.replace(captured, placeholder)
        return exc.response["Error"]["Code"], message
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


def _edge_tables(ec2, gateway_id: str) -> dict[str, str]:
    """``{route table id: association id}`` of every associated edge association of the gateway."""
    found = {}
    pages = ec2.get_paginator("describe_route_tables").paginate(
        Filters=[{"Name": "association.gateway-id", "Values": [gateway_id]}]
    )
    for page in pages:
        for table in page["RouteTables"]:
            for assoc in table["Associations"]:
                if assoc.get("GatewayId") == gateway_id and assoc["AssociationState"]["State"] == "associated":
                    found[table["RouteTableId"]] = assoc["RouteTableAssociationId"]
    return found


def _settle(ec2, gateway_id: str, want_tables: set[str], budget_s: float = 60.0) -> dict[str, str]:
    """Poll the gateway's edge associations until they name exactly ``want_tables``."""
    deadline = time.monotonic() + budget_s
    while True:
        found = _edge_tables(ec2, gateway_id)
        if set(found) == want_tables:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"gateway's edge associations name {sorted(found)!r}, expected {sorted(want_tables)!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An internet gateway holds one edge association: AssociateRouteTable naming a second table
    for it is refused and changes nothing, while ReplaceRouteTableAssociation moves the edge.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/gateway-route-tables.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-rtbedge-")

    vpc_id = ec2.create_vpc(CidrBlock=_NET, TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 30})

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=_tagged("internet-gateway", name)
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(_teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))

    tables = []
    for _ in range(2):
        rtb = ec2.create_route_table(VpcId=vpc_id, TagSpecifications=_tagged("route-table", name))
        rtb_id = rtb["RouteTable"]["RouteTableId"]
        ctx.on_cleanup(_teardown(lambda r=rtb_id: ec2.delete_route_table(RouteTableId=r),
                                 "InvalidRouteTableID.NotFound"))
        tables.append(rtb_id)
    table_a, table_b = tables

    # Legal neighbour: the gateway's first edge association is accepted.
    assoc_a = ec2.associate_route_table(RouteTableId=table_a, GatewayId=igw_id)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc_a),
                             "InvalidAssociationID.NotFound"))
    assert assoc_a.startswith("rtbassoc-"), f"edge association id {assoc_a!r} is not an rtbassoc- id"
    held = _settle(ec2, igw_id, {table_a})
    assert held == {table_a: assoc_a}, f"after the first edge association the gateway reads {held!r}"

    # The message names route table B by its id, which the helper replaces with a placeholder.
    got = _refusal(lambda: ec2.associate_route_table(RouteTableId=table_b, GatewayId=igw_id),
                   {table_b: _RTB_ID})
    want = ("Resource.AlreadyAssociated",
            f"the specified association for route table {_RTB_ID} conflicts with an existing association")
    assert got == want, f"a second edge association answered {got!r}, expected {want!r}"
    held = _edge_tables(ec2, igw_id)
    assert held == {table_a: assoc_a}, f"after the refusal the gateway reads {held!r}"
    b_assocs = ec2.describe_route_tables(RouteTableIds=[table_b])["RouteTables"][0]["Associations"]
    assert b_assocs == [], f"route table B gained associations from a refused call: {b_assocs!r}"

    moved = ec2.replace_route_table_association(AssociationId=assoc_a, RouteTableId=table_b)
    assoc_b = moved["NewAssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc_b),
                             "InvalidAssociationID.NotFound"))
    assert assoc_b.startswith("rtbassoc-"), f"replacement edge association id {assoc_b!r} is not an rtbassoc- id"
    held = _settle(ec2, igw_id, {table_b})
    assert held == {table_b: assoc_b}, f"after the replacement the gateway reads {held!r}"
    assert assoc_b != assoc_a, f"the replacement reused the old association id {assoc_b!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
