"""tgwc-unpropagated-route-table-blocked-from-return-route."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "tgwc-unpropagated-route-table-blocked-from-return-route"
GROUP = "environment-fidelity"
SERVICES = ["ec2"]


@tags("axis:negative-delivery", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An associated TGW table that nothing propagates into stays empty while the client table, fed by the
    same attachment, already holds 10.131.0.0/16; once the ECS attachment also propagates into the cache
    table, the same route arrives there."""
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-tgwc-ret-")
    (az1,) = _azs(ec2, 1)
    ecs_vpc = _vpc(ctx, ec2, "10.131.0.0/16", tag + "-app")
    cache_vpc = _vpc(ctx, ec2, "10.137.0.0/24", tag + "-cache")
    ecs_sub = _subnet(ctx, ec2, ecs_vpc, "10.131.0.0/20", az1, tag)
    cache_sub = _subnet(ctx, ec2, cache_vpc, "10.137.0.0/26", az1, tag)
    tgw = _tgw(ctx, ec2, tag)["TransitGatewayId"]
    client_trt = _tgw_rt(ctx, ec2, tgw, tag + "-client")
    cache_trt = _tgw_rt(ctx, ec2, tgw, tag + "-cache")
    ecs_att = _attach(ctx, ec2, tgw, ecs_vpc, [ecs_sub], tag + "-client")
    cache_att = _attach(ctx, ec2, tgw, cache_vpc, [cache_sub], tag + "-cache")

    ec2.associate_transit_gateway_route_table(TransitGatewayRouteTableId=client_trt,
                                              TransitGatewayAttachmentId=ecs_att)
    ec2.associate_transit_gateway_route_table(TransitGatewayRouteTableId=cache_trt,
                                              TransitGatewayAttachmentId=cache_att)
    ec2.enable_transit_gateway_route_table_propagation(TransitGatewayRouteTableId=client_trt,
                                                       TransitGatewayAttachmentId=ecs_att)

    back = ("10.131.0.0/16", "propagated", "active", ecs_att)
    # 1. barrier: the propagation machinery delivered to the table that asked for it
    got = _poll(lambda: _route_summary(_search(ec2, client_trt)), lambda s: back in s,
                description=f"client table {client_trt} receives the propagated ECS route")
    assert got == {back}, f"client table holds {got!r}"
    # 2. the claim: the associated-but-unpropagated table received nothing
    assoc = _poll(lambda: ec2.get_transit_gateway_route_table_associations(
        TransitGatewayRouteTableId=cache_trt)["Associations"],
        lambda a: [x.get("State") for x in a] == ["associated"],
        description=f"cache table {cache_trt} associated")
    assert [x["TransitGatewayAttachmentId"] for x in assoc] == [cache_att], f"associations {assoc!r}"
    empty = _search(ec2, cache_trt)
    assert empty == [], f"nothing propagates into {cache_trt}, yet it holds {empty!r}"
    props = ec2.get_transit_gateway_route_table_propagations(
        TransitGatewayRouteTableId=cache_trt)["TransitGatewayRouteTablePropagations"]
    assert props == [], f"the cache table should have no propagations, got {props!r}"
    # 3. repair the one missing thing; the SAME table must now receive the return route
    ec2.enable_transit_gateway_route_table_propagation(TransitGatewayRouteTableId=cache_trt,
                                                       TransitGatewayAttachmentId=ecs_att)
    fixed = _poll(lambda: _route_summary(_search(ec2, cache_trt)), lambda s: back in s,
                  description=f"cache table {cache_trt} receives the return route after repair")
    assert fixed == {back}, f"after repair the cache table holds {fixed!r}"


#: TGW, attachment and route-table state machines settle in tens of seconds on real AWS; the tail is
#: unbounded, so every wait is a poll against this deadline, never a sleep.
_TGW_DEADLINE_S = 600


def _poll(probe, predicate, *, timeout_s=_TGW_DEADLINE_S, interval_s=3.0, description="condition"):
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


_RETRYABLE = ("DependencyViolation", "IncorrectState", "InvalidState", "InUse", "Pending",
              "ClusterContainsServices", "ClusterContainsTasks", "UpdateInProgress")


def _retry_delete(call, what: str, *, budget_s: float = 900.0) -> None:
    """One teardown call, retried while a dependency drains; a final failure raises."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        try:
            call()
            return
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            last = exc
            text = f"{type(exc).__name__} {exc}"
            if "NotFound" in text or "does not exist" in text or "was deleted" in text:
                return
            if not any(t in text for t in _RETRYABLE):
                break
            time.sleep(5)
    raise RuntimeError(f"could not delete {what}: {last}")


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


#: The gateway's options: both default tables disabled.
_TGW_OPTIONS = {
    "AmazonSideAsn": 64512,
    "AutoAcceptSharedAttachments": "enable",
    "DefaultRouteTableAssociation": "disable",
    "DefaultRouteTablePropagation": "disable",
    "VpnEcmpSupport": "enable",
    "DnsSupport": "enable",
}


def _tgw(ctx, ec2, tag: str, description: str = "Gateway for VPC to access caches") -> dict:
    """A transit gateway with these options, polled to `available`."""
    made = ec2.create_transit_gateway(Description=description, Options=dict(_TGW_OPTIONS),
                                      TagSpecifications=_name(tag, "transit-gateway"))
    tgw = made["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_transit_gateway(TransitGatewayId=tgw),
                                         f"transit gateway {tgw}"))
    _poll(lambda: ec2.describe_transit_gateways(TransitGatewayIds=[tgw])["TransitGateways"][0]["State"],
          lambda s: s == "available", description=f"transit gateway {tgw} available")
    return made["TransitGateway"]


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
        try:
            _poll(lambda: _attachment_state(ec2, att), lambda s: s in ("deleted", "gone"),
                  interval_s=5.0, description=f"attachment {att} deleted")
        except AssertionError as exc:
            raise RuntimeError(f"{exc}") from exc

    ctx.on_cleanup(_drop)
    _poll(lambda: _attachment_state(ec2, att), lambda s: s == "available",
          description=f"attachment {att} available")
    return att


def _attachment_state(ec2, att: str) -> str:
    got = ec2.describe_transit_gateway_attachments(TransitGatewayAttachmentIds=[att])[
        "TransitGatewayAttachments"]
    return got[0]["State"] if got else "gone"


def _search(ec2, rt: str, states=("active", "blackhole")) -> list[dict]:
    return ec2.search_transit_gateway_routes(
        TransitGatewayRouteTableId=rt, Filters=[{"Name": "state", "Values": list(states)}])["Routes"]


def _route_summary(routes: list[dict]) -> set[tuple]:
    """(cidr, type, state, attachment-or-None) per TGW route, order-free."""
    out = set()
    for r in routes:
        atts = [a["TransitGatewayAttachmentId"] for a in r.get("TransitGatewayAttachments") or []]
        out.add((r["DestinationCidrBlock"], r["Type"], r["State"], atts[0] if atts else None))
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
