"""nfwr-implicit-main-association-invisible-to-subnet-filter."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "nfwr-implicit-main-association-invisible-to-subnet-filter"
GROUP = "egress-derivation"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Promoting a route table to main moves every implicit subnet with it; none gain an explicit row.

    `association.subnet-id` stays empty for an implicit subnet before and after the promotion.
    """
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-nfwr-impl-")
    (az,) = _azs(ec2, 1)
    vpc = _vpc(ctx, ec2, "10.1.0.0/16", tag)
    sub = _subnet(ctx, ec2, vpc, "10.1.0.0/24", az, tag)

    implicit = ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": [sub]}])["RouteTables"]
    assert implicit == [], (
        f"subnet {sub} has no explicit association, yet the filter returned "
        f"{[t['RouteTableId'] for t in implicit]!r}")
    before = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc]}, {"Name": "association.main", "Values": ["true"]}])[
        "RouteTables"]
    assert len(before) == 1, f"the VPC must have exactly one main table, got {len(before)}"
    orig_rt = before[0]["RouteTableId"]
    # Registered now, unconditionally: delete_vpc only cascades a table while it stays main, and a
    # promotion below demotes this one to an ordinary table the VPC's own delete will not touch.
    ctx.on_cleanup(lambda: _drop_route_table_unless_main(ec2, orig_rt, f"route table {orig_rt}"))
    main_assocs = before[0]["Associations"]
    assert [(a.get("Main"), a.get("SubnetId")) for a in main_assocs] == [(True, None)], (
        f"the main table's associations read {main_assocs!r}; implicit membership names no subnet")
    main_assoc_id = main_assocs[0]["RouteTableAssociationId"]

    promoted = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=_name(tag + "-promoted", "route-table"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _drop_route_table_unless_main(
        ec2, promoted, f"route table {promoted}"))
    new_assoc_id = ec2.replace_route_table_association(
        AssociationId=main_assoc_id, RouteTableId=promoted)["NewAssociationId"]
    assert new_assoc_id != main_assoc_id, (
        f"promoting {promoted} to main kept the original association id {main_assoc_id!r}")

    now_main = _poll(lambda: ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc]}, {"Name": "association.main", "Values": ["true"]}])[
        "RouteTables"], lambda ts: [t["RouteTableId"] for t in ts] == [promoted],
        description=f"VPC {vpc} main table becomes {promoted}")
    main_row = now_main[0]["Associations"]
    assert [(a.get("Main"), a.get("SubnetId"), a.get("RouteTableAssociationId")) for a in main_row
            ] == [(True, None, new_assoc_id)], (
        f"the promoted table's main association reads {main_row!r}")

    orig_after = ec2.describe_route_tables(RouteTableIds=[orig_rt])["RouteTables"][0]
    assert orig_after["Associations"] == [], (
        f"the demoted table {orig_rt} should carry no association once {promoted} is main, got "
        f"{orig_after['Associations']!r}")

    still_implicit = ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": [sub]}])["RouteTables"]
    assert still_implicit == [], (
        f"subnet {sub} gained no per-subnet association from the promotion, yet the filter "
        f"returned {[t['RouteTableId'] for t in still_implicit]!r}")


#: Transit gateway, attachment, route-table and instance state machines settle in seconds to a few
#: minutes on real AWS; the tail is unbounded, so every wait is a poll against this deadline.
_EC2_DEADLINE_S = 600


def _poll(probe, predicate, *, timeout_s=_EC2_DEADLINE_S, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


_RETRYABLE = ("DependencyViolation", "IncorrectState", "InvalidState", "InUse", "Pending")


def _retry_delete(call, what: str, *, budget_s: float = 900.0) -> None:
    """One teardown call, retried while a dependency drains; raises if it never clears."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        try:
            call()
            return
        except Exception as exc:  # noqa: BLE001 - re-raised below when it is not retryable
            last = exc
            text = f"{type(exc).__name__} {exc}"
            if "NotFound" in text or "does not exist" in text:
                return
            if not any(t in text for t in _RETRYABLE):
                raise
            time.sleep(5)
    raise AssertionError(f"could not delete {what} within {budget_s}s: {last}")


def _drop_route_table_unless_main(ec2, rt: str, what: str) -> None:
    """Delete rt unless it is now the VPC's main table; the VPC's own delete cascades that one."""
    table = ec2.describe_route_tables(RouteTableIds=[rt])["RouteTables"][0]
    if any(a.get("Main") for a in table["Associations"]):
        return
    _retry_delete(lambda: ec2.delete_route_table(RouteTableId=rt), what)


def _azs(ec2, n: int) -> list[str]:
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]]
    assert len(zones) >= n, f"region has {len(zones)} available zones {zones!r}; need {n}"
    return sorted(zones)[:n]


def _name(tag: str, rtype: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": [{"Key": "Name", "Value": tag}]}]


def _vpc(ctx, ec2, cidr: str, tag: str) -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_name(tag, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> str:
    sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_name(tag, "subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_subnet(SubnetId=sid), f"subnet {sid}"))
    return sid


def _route_table(ctx, ec2, vpc: str, subnet: str | None, tag: str) -> str:
    """A custom route table, explicitly associated with `subnet` when one is given."""
    rt = ec2.create_route_table(VpcId=vpc, TagSpecifications=_name(tag, "route-table"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_route_table(RouteTableId=rt),
                                         f"route table {rt}"))
    if subnet:
        assoc = ec2.associate_route_table(RouteTableId=rt, SubnetId=subnet)["AssociationId"]
        ctx.on_cleanup(lambda: _retry_delete(
            lambda: ec2.disassociate_route_table(AssociationId=assoc), f"association {assoc}"))
    return rt


def _igw(ctx, ec2, tag: str) -> str:
    igw = ec2.create_internet_gateway(TagSpecifications=_name(tag, "internet-gateway"))[
        "InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                                         f"internet gateway {igw}"))
    return igw


def _attach_igw(ctx, ec2, igw: str, vpc: str) -> None:
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
        f"igw attachment {igw}/{vpc}"))


def _routes(ec2, rt: str) -> list[tuple]:
    """(destination, target) per route, order-free; the target is whichever *Id key is set."""
    out = []
    for r in ec2.describe_route_tables(RouteTableIds=[rt])["RouteTables"][0]["Routes"]:
        target = next((r[k] for k in ("GatewayId", "TransitGatewayId", "NatGatewayId",
                                      "NetworkInterfaceId", "VpcPeeringConnectionId") if r.get(k)),
                      None)
        out.append((r.get("DestinationCidrBlock"), target))
    return sorted(out)


#: The gateway's options: both default tables disabled.
_TGW_OPTIONS = {
    "AmazonSideAsn": 64512,
    "DefaultRouteTableAssociation": "disable",
    "DefaultRouteTablePropagation": "disable",
    "VpnEcmpSupport": "enable",
    "DnsSupport": "enable",
}


def _tgw(ctx, ec2, tag: str) -> str:
    """A transit gateway with `_TGW_OPTIONS`, polled to `available`."""
    tgw = ec2.create_transit_gateway(Description="sim2real nfwr", Options=dict(_TGW_OPTIONS),
                                     TagSpecifications=_name(tag, "transit-gateway"))[
        "TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_transit_gateway(TransitGatewayId=tgw),
                                         f"transit gateway {tgw}"))
    _poll(lambda: ec2.describe_transit_gateways(TransitGatewayIds=[tgw])["TransitGateways"][0]["State"],
          lambda s: s == "available", description=f"transit gateway {tgw} available")
    return tgw


def _tgw_rt(ctx, ec2, tgw: str, tag: str) -> str:
    rt = ec2.create_transit_gateway_route_table(
        TransitGatewayId=tgw, TagSpecifications=_name(tag, "transit-gateway-route-table"))[
        "TransitGatewayRouteTable"]["TransitGatewayRouteTableId"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec2.delete_transit_gateway_route_table(TransitGatewayRouteTableId=rt),
        f"tgw route table {rt}"))
    _poll(lambda: ec2.describe_transit_gateway_route_tables(TransitGatewayRouteTableIds=[rt])[
        "TransitGatewayRouteTables"][0]["State"], lambda s: s == "available",
        description=f"tgw route table {rt} available")
    return rt


def _attach(ctx, ec2, tgw: str, vpc: str, subnets: list[str], tag: str) -> str:
    """A VPC attachment polled to `available`; its cleanup waits for `deleted` so the subnets free."""
    att = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw, VpcId=vpc, SubnetIds=subnets,
        TagSpecifications=_name(tag, "transit-gateway-attachment"))[
        "TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]

    def _drop() -> None:
        _retry_delete(lambda: ec2.delete_transit_gateway_vpc_attachment(
            TransitGatewayAttachmentId=att), f"tgw attachment {att}")
        _poll(lambda: _attachment_state(ec2, att), lambda s: s in ("deleted", "gone"),
              interval_s=5.0, description=f"attachment {att} deleted")

    ctx.on_cleanup(_drop)
    _poll(lambda: _attachment_state(ec2, att), lambda s: s == "available",
          description=f"attachment {att} available")
    return att


def _attachment_state(ec2, att: str) -> str:
    got = ec2.describe_transit_gateway_attachments(TransitGatewayAttachmentIds=[att])[
        "TransitGatewayAttachments"]
    return got[0]["State"] if got else "gone"


def _search(ec2, rt: str, name: str, values: list[str]) -> set[tuple]:
    """(cidr, state, attachment-or-None) per route the filter returns, order-free."""
    routes = ec2.search_transit_gateway_routes(
        TransitGatewayRouteTableId=rt, Filters=[{"Name": name, "Values": values}])["Routes"]
    out = set()
    for r in routes:
        atts = [a["TransitGatewayAttachmentId"] for a in r.get("TransitGatewayAttachments") or []]
        out.add((r["DestinationCidrBlock"], r["State"], atts[0] if atts else None))
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
