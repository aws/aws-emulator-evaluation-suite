"""disassociate-transit-gateway-route-table-not-associated-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disassociate-transit-gateway-route-table-not-associated-rejected"
GROUP = "transit-gateway-routing"
SERVICES = ["ec2"]


def _labels(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; a failure other than the resource's not-found code raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, ok, label: str, budget_s: float):
    """Read until ``ok(value)``; raise with the last value once ``budget_s`` passes."""
    deadline = time.monotonic() + budget_s
    nap = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last {value!r}")
        time.sleep(nap)
        nap = min(2.0, nap * 1.5)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, it returned {answer!r}")


def _gateway_state(ec2, tgw_id: str) -> str:
    try:
        rows = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidTransitGatewayID.NotFound":
            return "gone"
        raise
    return rows[0]["State"] if rows else "gone"


def _table_state(ec2, rtb_id: str) -> str:
    try:
        rows = ec2.describe_transit_gateway_route_tables(TransitGatewayRouteTableIds=[rtb_id])[
            "TransitGatewayRouteTables"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidRouteTableID.NotFound":
            return "gone"
        raise
    return rows[0]["State"] if rows else "gone"


def _vpc_attachment_state(ec2, attachment_id: str) -> str:
    try:
        rows = ec2.describe_transit_gateway_vpc_attachments(
            TransitGatewayAttachmentIds=[attachment_id])["TransitGatewayVpcAttachments"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidTransitGatewayAttachmentID.NotFound":
            return "gone"
        raise
    return rows[0]["State"] if rows else "gone"


def _table_links(ec2, rtb_id: str) -> dict[str, str]:
    """Attachment id -> association state for every association the route table lists."""
    links: dict[str, str] = {}
    for page in ec2.get_paginator("get_transit_gateway_route_table_associations").paginate(
            TransitGatewayRouteTableId=rtb_id):
        for row in page["Associations"]:
            links[row["TransitGatewayAttachmentId"]] = row["State"]
    return links


def _attachment_association(ec2, attachment_id: str) -> dict:
    rows = ec2.describe_transit_gateway_attachments(TransitGatewayAttachmentIds=[attachment_id])[
        "TransitGatewayAttachments"]
    return rows[0].get("Association") or {}


def _drop_gateway(ec2, tgw_id: str) -> None:
    if _gateway_state(ec2, tgw_id) not in ("deleted", "gone"):
        ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    _poll(lambda: _gateway_state(ec2, tgw_id), lambda s: s in ("deleted", "gone"), "gateway deleted", 500.0)


def _drop_table(ec2, rtb_id: str) -> None:
    if _table_state(ec2, rtb_id) not in ("deleted", "gone", "deleting"):
        ec2.delete_transit_gateway_route_table(TransitGatewayRouteTableId=rtb_id)
    _poll(lambda: _table_state(ec2, rtb_id), lambda s: s in ("deleted", "gone"), "route table deleted", 300.0)


def _drop_attachment(ec2, attachment_id: str) -> None:
    _poll(lambda: _vpc_attachment_state(ec2, attachment_id), lambda s: s not in ("pending", "modifying"),
          "attachment settled", 300.0)
    if _vpc_attachment_state(ec2, attachment_id) not in ("deleted", "gone", "deleting"):
        ec2.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=attachment_id)
    _poll(lambda: _vpc_attachment_state(ec2, attachment_id), lambda s: s in ("deleted", "gone"),
          "attachment deleted", 400.0)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Disassociating an attachment from a route table it is not associated with is refused and its
    real association stays; disassociating from its own table goes through and frees it to move.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/tgw-route-tables.html
    """
    ec2 = ctx.client("ec2")

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, f"no available Availability Zone in {ctx.region!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.83.0.0/16",
                            TagSpecifications=_labels("vpc", ctx.unique_name("sim2real-tgwrt-vpc")))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"VPC id has an unexpected form: {vpc_id!r}"

    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.83.4.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=_labels("subnet", ctx.unique_name("sim2real-tgwrt-sub")))[
        "Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
    assert subnet_id.startswith("subnet-"), f"subnet id has an unexpected form: {subnet_id!r}"

    tgw_id = ec2.create_transit_gateway(
        Description="sim2real route table association",
        Options={"DefaultRouteTableAssociation": "disable", "DefaultRouteTablePropagation": "disable"},
        TagSpecifications=_labels("transit-gateway", ctx.unique_name("sim2real-tgwrt")),
    )["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(lambda t=tgw_id: _drop_gateway(ec2, t))
    assert tgw_id.startswith("tgw-"), f"transit gateway id has an unexpected form: {tgw_id!r}"
    _poll(lambda: _gateway_state(ec2, tgw_id), lambda s: s == "available", "gateway available", 600.0)

    tables = []
    for label in ("own", "other"):
        rtb_id = ec2.create_transit_gateway_route_table(
            TransitGatewayId=tgw_id,
            TagSpecifications=_labels("transit-gateway-route-table", ctx.unique_name(f"sim2real-tgwrt-{label}")),
        )["TransitGatewayRouteTable"]["TransitGatewayRouteTableId"]
        ctx.on_cleanup(lambda r=rtb_id: _drop_table(ec2, r))
        assert rtb_id.startswith("tgw-rtb-"), f"route table id has an unexpected form: {rtb_id!r}"
        tables.append(rtb_id)
    own_rtb, other_rtb = tables
    for rtb_id in tables:
        _poll(lambda r=rtb_id: _table_state(ec2, r), lambda s: s == "available", "route table available", 300.0)

    attachment_id = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw_id, VpcId=vpc_id, SubnetIds=[subnet_id],
        TagSpecifications=_labels("transit-gateway-attachment", ctx.unique_name("sim2real-tgwrt-att")),
    )["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]
    ctx.on_cleanup(lambda a=attachment_id: _drop_attachment(ec2, a))
    assert attachment_id.startswith("tgw-attach-"), f"attachment id has an unexpected form: {attachment_id!r}"
    _poll(lambda: _vpc_attachment_state(ec2, attachment_id), lambda s: s == "available", "attachment available", 600.0)

    ec2.associate_transit_gateway_route_table(TransitGatewayRouteTableId=own_rtb, TransitGatewayAttachmentId=attachment_id)
    _poll(lambda: _table_links(ec2, own_rtb), lambda m: m.get(attachment_id) == "associated",
          "association with its own table", 300.0)

    code, message = _refusal(lambda: ec2.disassociate_transit_gateway_route_table(
        TransitGatewayRouteTableId=other_rtb, TransitGatewayAttachmentId=attachment_id))
    assert (code, message) == (
        "InvalidAssociation.NotFound",
        f"Association {attachment_id} does not exists in Transit Gateway Route Table {other_rtb}.",
    ), f"unexpected refusal for a table the attachment is not associated with: {(code, message)!r}"

    still = _table_links(ec2, own_rtb)
    assert still.get(attachment_id) == "associated", f"the refused call must keep the real association, read {still!r}"
    other_links = _table_links(ec2, other_rtb)
    assert attachment_id not in other_links, f"the other table must not list the attachment, read {other_links!r}"
    seen = _attachment_association(ec2, attachment_id)
    assert seen.get("TransitGatewayRouteTableId") == own_rtb, (
        f"the attachment should still name its own table, read {seen!r}"
    )

    released = ec2.disassociate_transit_gateway_route_table(
        TransitGatewayRouteTableId=own_rtb, TransitGatewayAttachmentId=attachment_id)["Association"]
    assert released["TransitGatewayRouteTableId"] == own_rtb and released["TransitGatewayAttachmentId"] == attachment_id, (
        f"disassociate answered for another pair: {released!r}"
    )
    assert released["State"] in ("disassociating", "disassociated"), (
        f"disassociate should start the removal, got {released['State']!r}"
    )
    _poll(lambda: _table_links(ec2, own_rtb), lambda m: attachment_id not in m,
          "association removed from its table", 300.0)
    _poll(lambda: _attachment_association(ec2, attachment_id), lambda a: a == {},
          "attachment without an association", 120.0)

    ec2.associate_transit_gateway_route_table(TransitGatewayRouteTableId=other_rtb, TransitGatewayAttachmentId=attachment_id)
    moved = _poll(lambda: _table_links(ec2, other_rtb), lambda m: m.get(attachment_id) == "associated",
                  "association with the other table", 300.0)
    assert moved.get(attachment_id) == "associated", f"the freed attachment should associate elsewhere, read {moved!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
