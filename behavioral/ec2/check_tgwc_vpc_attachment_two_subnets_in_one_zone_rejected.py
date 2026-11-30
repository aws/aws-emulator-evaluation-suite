"""tgwc-vpc-attachment-two-subnets-in-one-zone-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "tgwc-vpc-attachment-two-subnets-in-one-zone-rejected"
GROUP = "transit-gateway-routing"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A VPC attachment naming two subnets in the same zone is rejected outright, creating nothing;
    one subnet per zone is accepted."""
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-tgwc-az-")
    az1, az2 = _azs(ec2, 2)
    vpc = _vpc(ctx, ec2, "10.131.0.0/16", tag)
    same = [_subnet(ctx, ec2, vpc, "10.131.0.0/20", az1, tag),
            _subnet(ctx, ec2, vpc, "10.131.16.0/20", az1, tag)]
    other = _subnet(ctx, ec2, vpc, "10.131.32.0/20", az2, tag)
    tgw = _tgw(ctx, ec2, tag)["TransitGatewayId"]

    code, message = _error(lambda: ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw, VpcId=vpc, SubnetIds=same))
    expected_message = "Duplicate Subnets for same AZ"
    assert code == "DuplicateSubnetsInSameZone", f"two subnets in {az1} answered {code!r}: {message!r}"
    assert message == expected_message, f"the refusal's message was {message!r}, expected {expected_message!r}"
    present = ec2.describe_transit_gateway_attachments(Filters=[
        {"Name": "transit-gateway-id", "Values": [tgw]},
        {"Name": "state", "Values": ["pending", "available", "pendingAcceptance"]}])[
        "TransitGatewayAttachments"]
    assert present == [], f"the refused request left attachments {present!r}"

    # Positive control: one subnet per zone.
    att = _attach(ctx, ec2, tgw, vpc, [same[0], other], tag)
    got = ec2.describe_transit_gateway_vpc_attachments(TransitGatewayAttachmentIds=[att])[
        "TransitGatewayVpcAttachments"][0]
    assert sorted(got["SubnetIds"]) == sorted([same[0], other]), f"attachment subnets {got!r}"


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


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


_RETRYABLE = ("DependencyViolation", "IncorrectState", "InvalidState", "InUse", "Pending",
              "ClusterContainsServices", "ClusterContainsTasks", "UpdateInProgress")


def _retry_delete(call, *, budget_s: float = 900.0) -> None:
    """One teardown call, retried while a dependency drains; a failed delete raises."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if "NotFound" in code:
                return
            if code not in _RETRYABLE or time.monotonic() >= deadline:
                raise
            time.sleep(5)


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
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc)))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> str:
    sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_name(tag, "subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_subnet(SubnetId=sid)))
    return sid


def _route_table(ctx, ec2, vpc: str, subnet: str | None, tag: str) -> str:
    """A custom route table, explicitly associated with `subnet` when one is given."""
    rt = ec2.create_route_table(VpcId=vpc, TagSpecifications=_name(tag, "route-table"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_route_table(RouteTableId=rt)))
    if subnet:
        assoc = ec2.associate_route_table(RouteTableId=rt, SubnetId=subnet)["AssociationId"]
        ctx.on_cleanup(lambda: _retry_delete(
            lambda: ec2.disassociate_route_table(AssociationId=assoc)))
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
    """A transit gateway with `_TGW_OPTIONS`, polled to `available`."""
    made = ec2.create_transit_gateway(Description=description, Options=dict(_TGW_OPTIONS),
                                      TagSpecifications=_name(tag, "transit-gateway"))
    tgw = made["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_transit_gateway(TransitGatewayId=tgw)))
    _poll(lambda: ec2.describe_transit_gateways(TransitGatewayIds=[tgw])["TransitGateways"][0]["State"],
          lambda s: s == "available", description=f"transit gateway {tgw} available")
    return made["TransitGateway"]


def _tgw_rt(ctx, ec2, tgw: str, tag: str) -> str:
    rt = ec2.create_transit_gateway_route_table(
        TransitGatewayId=tgw, TagSpecifications=_name(tag, "transit-gateway-route-table"))[
        "TransitGatewayRouteTable"]["TransitGatewayRouteTableId"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec2.delete_transit_gateway_route_table(TransitGatewayRouteTableId=rt)))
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
            TransitGatewayAttachmentId=att))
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
