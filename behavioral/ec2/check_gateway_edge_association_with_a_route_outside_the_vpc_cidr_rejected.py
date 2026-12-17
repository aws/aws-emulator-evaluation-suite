"""gateway-edge-association-with-a-route-outside-the-vpc-cidr-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-edge-association-with-a-route-outside-the-vpc-cidr-rejected"
GROUP = "route-table-association"
SERVICES = ["ec2"]

_VPC_CIDR = "10.87.0.0/16"
# A documentation range outside the VPC, routed to the gateway the table is then bound to.
_FOREIGN_CIDR = "198.51.100.0/24"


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


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {answer!r}")


def _tagged(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _gateway_associations(ec2, table_id: str, igw_id: str) -> list:
    table = ec2.describe_route_tables(RouteTableIds=[table_id])["RouteTables"][0]
    return [a for a in table.get("Associations", []) if a.get("GatewayId") == igw_id]


def _wait_for(read, done, what: str, budget_s: float = 60.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A table routing outside its VPC CIDR is refused as a gateway edge table: RouteNotSupported.

    The refusal binds nothing to the gateway.
    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/gateway-route-tables.html
    """
    ec2 = ctx.client("ec2")

    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR, TagSpecifications=_tagged("vpc", ctx.unique_name("sim2real-edge-vpc-"))
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=_tagged("internet-gateway", ctx.unique_name("sim2real-edge-igw-"))
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(_teardown(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
                             "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))

    table_id = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=_tagged("route-table", ctx.unique_name("sim2real-edge-rtb-"))
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=table_id),
                             "InvalidRouteTableID.NotFound"))

    ec2.create_route(RouteTableId=table_id, DestinationCidrBlock=_FOREIGN_CIDR, GatewayId=igw_id)

    def unbind_gateway() -> None:
        """Remove every live gateway association on the table, so the table, gateway and VPC can go."""
        live = [a["RouteTableAssociationId"] for a in _gateway_associations(ec2, table_id, igw_id)
                if a.get("AssociationState", {}).get("State") not in ("disassociating", "disassociated")]
        for live_id in live:
            try:
                ec2.disassociate_route_table(AssociationId=live_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidAssociationID.NotFound":
                    raise

    # Registered before the refused call, so an association a target wrongly binds is still removed.
    ctx.on_cleanup(_teardown(unbind_gateway, "InvalidRouteTableID.NotFound"))

    code, message = _refused(lambda: ec2.associate_route_table(RouteTableId=table_id, GatewayId=igw_id))
    assert (code, message) == (
        "RouteNotSupported",
        "Route table contains unsupported route destination. The unsupported route destination is "
        "less specific than or non-overlapping with VPC local CIDR.",
    ), (
        f"edge association with a route outside the VPC CIDR answered {(code, message)!r}"
    )
    stray = _gateway_associations(ec2, table_id, igw_id)
    assert stray == [], f"the refused edge association left associations on the table: {stray!r}"

    ec2.delete_route(RouteTableId=table_id, DestinationCidrBlock=_FOREIGN_CIDR)
    assoc_id = ec2.associate_route_table(RouteTableId=table_id, GatewayId=igw_id)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc_id),
                             "InvalidAssociationID.NotFound"))
    assert re.fullmatch(r"rtbassoc-[0-9a-f]{8,17}", assoc_id), f"AssociationId has shape {assoc_id!r}"

    bound = _wait_for(
        lambda: _gateway_associations(ec2, table_id, igw_id),
        lambda found: [a.get("AssociationState", {}).get("State") for a in found] == ["associated"],
        "an associated gateway association",
    )
    assert bound[0]["RouteTableAssociationId"] == assoc_id, (
        f"the table's gateway association is {bound[0]['RouteTableAssociationId']!r}, not the id the "
        f"call returned {assoc_id!r}"
    )
    assert bound[0].get("Main") is False, f"the edge association reads Main={bound[0].get('Main')!r}"

    ec2.disassociate_route_table(AssociationId=assoc_id)
    _wait_for(
        lambda: _gateway_associations(ec2, table_id, igw_id),
        lambda found: all(a.get("AssociationState", {}).get("State") == "disassociated" for a in found),
        "no live gateway association after DisassociateRouteTable",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
