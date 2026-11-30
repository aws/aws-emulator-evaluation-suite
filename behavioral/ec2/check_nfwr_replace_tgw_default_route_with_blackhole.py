"""nfwr-replace-tgw-default-route-with-blackhole."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "nfwr-replace-tgw-default-route-with-blackhole"
GROUP = "transit-gateway-route-search"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ReplaceTransitGatewayRoute rewrites the default route's target in place, not alongside it.

    Afterwards the one default route has no attachment and State=blackhole, a `state=active` search
    no longer returns it, and a `state=blackhole` search does.
    """
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-nfwr-bh-")
    (az,) = _azs(ec2, 1)
    vpc = _vpc(ctx, ec2, "10.2.0.0/16", tag)
    sub = _subnet(ctx, ec2, vpc, "10.2.0.0/24", az, tag)
    tgw = _tgw(ctx, ec2, tag)
    trt = _tgw_rt(ctx, ec2, tgw, tag)
    att = _attach(ctx, ec2, tgw, vpc, [sub], tag)
    ec2.create_transit_gateway_route(DestinationCidrBlock="0.0.0.0/0", TransitGatewayRouteTableId=trt,
                                     TransitGatewayAttachmentId=att)
    before = _poll(lambda: _search(ec2, trt, "route-search.exact-match", ["0.0.0.0/0"]),
                   lambda s: s == {("0.0.0.0/0", "active", att)},
                   description=f"default route active to {att}")
    assert before == {("0.0.0.0/0", "active", att)}, f"before replace: {sorted(before)!r}"

    replaced = ec2.replace_transit_gateway_route(DestinationCidrBlock="0.0.0.0/0",
                                                 TransitGatewayRouteTableId=trt, Blackhole=True)["Route"]
    assert (replaced["State"], replaced.get("TransitGatewayAttachments")) == ("blackhole", None), (
        f"ReplaceTransitGatewayRoute returned {replaced!r}")

    after = _poll(lambda: _search(ec2, trt, "route-search.exact-match", ["0.0.0.0/0"]),
                  lambda s: s == {("0.0.0.0/0", "blackhole", None)},
                  description="the default route reads blackhole with no attachment")
    assert after == {("0.0.0.0/0", "blackhole", None)}, f"after replace: {sorted(after)!r}"
    active = _search(ec2, trt, "state", ["active"])
    assert active == set(), f"state=active still returns {sorted(active)!r}"
    dark = _search(ec2, trt, "state", ["blackhole"])
    assert dark == {("0.0.0.0/0", "blackhole", None)}, f"state=blackhole returned {sorted(dark)!r}"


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
            if "NotFound" in text or "does not exist" in text:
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
