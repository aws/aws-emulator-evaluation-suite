"""tgwc-attachments-associate-propagate-and-route-both-vpcs."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "tgwc-attachments-associate-propagate-and-route-both-vpcs"
GROUP = "transit-gateway-routing"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With default tables disabled a new VPC attachment has no Association; after explicit association
    and propagation the client table holds the propagated VPC route and the static cache route, the
    resource-id filter resolves the cache VPC's table, and both VPCs accept a route via the gateway."""
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-tgwc-wire-")
    az1, az2 = _azs(ec2, 2)
    ecs_vpc = _vpc(ctx, ec2, "10.131.0.0/16", tag + "-app")
    cache_vpc = _vpc(ctx, ec2, "10.137.0.0/24", tag + "-cache")
    ecs_subs = [_subnet(ctx, ec2, ecs_vpc, "10.131.0.0/20", az1, tag),
                _subnet(ctx, ec2, ecs_vpc, "10.131.16.0/20", az2, tag)]
    cache_sub = _subnet(ctx, ec2, cache_vpc, "10.137.0.0/26", az1, tag)
    ecs_rt = _route_table(ctx, ec2, ecs_vpc, ecs_subs[0], tag)
    cache_rt = _route_table(ctx, ec2, cache_vpc, cache_sub, tag)

    tgw = _tgw(ctx, ec2, tag)["TransitGatewayId"]
    client_trt = _tgw_rt(ctx, ec2, tgw, tag + "-client")
    cache_trt = _tgw_rt(ctx, ec2, tgw, tag + "-cache")
    ecs_att = _attach(ctx, ec2, tgw, ecs_vpc, ecs_subs, tag + "-client")
    cache_att = _attach(ctx, ec2, tgw, cache_vpc, [cache_sub], tag + "-cache")

    # The omission: default association disabled, so a new attachment is associated with nothing.
    fresh = ec2.describe_transit_gateway_attachments(TransitGatewayAttachmentIds=[ecs_att])[
        "TransitGatewayAttachments"][0]
    assert "Association" not in fresh, f"an attachment with no default table reads {fresh!r}"

    ec2.associate_transit_gateway_route_table(TransitGatewayRouteTableId=client_trt,
                                              TransitGatewayAttachmentId=ecs_att)
    ec2.associate_transit_gateway_route_table(TransitGatewayRouteTableId=cache_trt,
                                              TransitGatewayAttachmentId=cache_att)
    ec2.enable_transit_gateway_route_table_propagation(TransitGatewayRouteTableId=client_trt,
                                                       TransitGatewayAttachmentId=ecs_att)
    ec2.create_transit_gateway_route(DestinationCidrBlock="10.137.0.0/24",
                                     TransitGatewayRouteTableId=client_trt,
                                     TransitGatewayAttachmentId=cache_att)

    want = {("10.131.0.0/16", "propagated", "active", ecs_att),
            ("10.137.0.0/24", "static", "active", cache_att)}
    routes = _poll(lambda: _route_summary(_search(ec2, client_trt)), lambda s: s == want,
                   description=f"client table {client_trt} holds {want!r}")
    assert routes == want, f"client table routes {routes!r}"

    # The derivation: resource-id -> attachment -> associated table.
    by_vpc = _poll(lambda: ec2.describe_transit_gateway_attachments(Filters=[
        {"Name": "transit-gateway-id", "Values": [tgw]},
        {"Name": "resource-id", "Values": [cache_vpc]}])["TransitGatewayAttachments"],
        lambda a: len(a) == 1 and (a[0].get("Association") or {}).get("State") == "associated",
        description="cache attachment associated")
    assert by_vpc[0]["TransitGatewayAttachmentId"] == cache_att, f"resource-id filter: {by_vpc!r}"
    assert by_vpc[0]["Association"]["TransitGatewayRouteTableId"] == cache_trt, (
        f"the cache attachment is associated with {by_vpc[0]['Association']!r}, not {cache_trt}")
    vpcs = ec2.describe_transit_gateway_attachments(Filters=[
        {"Name": "transit-gateway-id", "Values": [tgw]},
        {"Name": "resource-type", "Values": ["vpc"]}])["TransitGatewayAttachments"]
    assert sorted(a["ResourceId"] for a in vpcs) == sorted([ecs_vpc, cache_vpc]), (
        f"resource-type=vpc returned {[(a['TransitGatewayAttachmentId'], a['ResourceId']) for a in vpcs]!r}")
    props = ec2.get_transit_gateway_route_table_propagations(
        TransitGatewayRouteTableId=client_trt)["TransitGatewayRouteTablePropagations"]
    assert [(p["TransitGatewayAttachmentId"], p["ResourceId"], p["State"]) for p in props] == [
        (ecs_att, ecs_vpc, "enabled")], f"client table propagations {props!r}"

    # The fix, VPC side: both directions now resolve through the gateway.
    for rt, dest in ((ecs_rt, "10.137.0.0/24"), (cache_rt, "10.131.0.0/16")):
        assert ec2.create_route(RouteTableId=rt, DestinationCidrBlock=dest,
                                TransitGatewayId=tgw)["Return"] is True, f"{rt} refused {dest}"
        got = {r.get("DestinationCidrBlock"): r for r in
               ec2.describe_route_tables(RouteTableIds=[rt])["RouteTables"][0]["Routes"]}
        assert (got.get(dest) or {}).get("TransitGatewayId") == tgw, f"{rt} routes {got!r}"
        assert got[dest]["State"] == "active" and got[dest]["Origin"] == "CreateRoute", (
            f"{rt} route {dest} reads {got[dest]!r}")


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
