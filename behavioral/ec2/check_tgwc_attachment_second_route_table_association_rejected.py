"""tgwc-attachment-second-route-table-association-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "tgwc-attachment-second-route-table-association-rejected"
GROUP = "transit-gateway-routing"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An attachment already associated with one TGW table cannot be associated with a second.

    Real AWS rejects the second association and leaves the first in place; propagating that same
    attachment into the second table is allowed, since propagation is not exclusive like association.
    """
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-tgwc-2as-")
    (az1,) = _azs(ec2, 1)
    vpc = _vpc(ctx, ec2, "10.137.0.0/24", tag)
    sub = _subnet(ctx, ec2, vpc, "10.137.0.0/26", az1, tag)
    tgw = _tgw(ctx, ec2, tag)["TransitGatewayId"]
    cache_trt = _tgw_rt(ctx, ec2, tgw, tag + "-cache")
    client_trt = _tgw_rt(ctx, ec2, tgw, tag + "-client")
    att = _attach(ctx, ec2, tgw, vpc, [sub], tag)

    ec2.associate_transit_gateway_route_table(TransitGatewayRouteTableId=cache_trt,
                                              TransitGatewayAttachmentId=att)
    _poll(lambda: (_attachment(ec2, att).get("Association") or {}).get("State"),
          lambda s: s == "associated", description=f"{att} associated")
    code, message = _client_error(lambda: ec2.associate_transit_gateway_route_table(
        TransitGatewayRouteTableId=client_trt, TransitGatewayAttachmentId=att))
    assert code == "Resource.AlreadyAssociated", f"a second association answered {code!r}"
    expected_message = f"Transit Gateway Attachment {att} is already associated to a route table."
    assert message == expected_message, f"expected {expected_message!r}, got {message!r}"
    assoc = _attachment(ec2, att)["Association"]
    assert assoc["TransitGatewayRouteTableId"] == cache_trt, f"the association moved: {assoc!r}"
    second = ec2.get_transit_gateway_route_table_associations(
        TransitGatewayRouteTableId=client_trt)["Associations"]
    assert second == [], f"the refused table lists associations {second!r}"

    # Positive control: propagation into the other table is not exclusive.
    ec2.enable_transit_gateway_route_table_propagation(TransitGatewayRouteTableId=client_trt,
                                                       TransitGatewayAttachmentId=att)
    got = _poll(lambda: _route_summary(_search(ec2, client_trt)), lambda s: len(s) > 0,
                description=f"{client_trt} receives the propagated cache route")
    assert got == {("10.137.0.0/24", "propagated", "active", att)}, f"propagated routes {got!r}"


def _attachment(ec2, att: str) -> dict:
    return ec2.describe_transit_gateway_attachments(TransitGatewayAttachmentIds=[att])[
        "TransitGatewayAttachments"][0]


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


def _client_error(fn) -> tuple[str, str]:
    """The (code, message) of fn()'s ClientError; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


_BUSY = ("DependencyViolation", "IncorrectState", "InvalidState", "InUse", "Pending")


def _delete_with_retry(call, *, gone: tuple[str, ...], attempts: int = 180, delay: float = 5.0) -> None:
    """Delete, tolerating 'already gone' and retrying 'still referenced'; raises on anything else."""
    from botocore.exceptions import ClientError

    for attempt in range(attempts):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if code in _BUSY and attempt < attempts - 1:
                time.sleep(delay)
                continue
            raise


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
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_vpc(VpcId=vpc),
                                              gone=("InvalidVpcID.NotFound",)))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> str:
    sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_name(tag, "subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_subnet(SubnetId=sid),
                                              gone=("InvalidSubnetID.NotFound",)))
    return sid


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
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_transit_gateway(TransitGatewayId=tgw),
                                              gone=("InvalidTransitGatewayID.NotFound",)))
    _poll(lambda: ec2.describe_transit_gateways(TransitGatewayIds=[tgw])["TransitGateways"][0]["State"],
          lambda s: s == "available", description=f"transit gateway {tgw} available")
    return made["TransitGateway"]


def _tgw_rt(ctx, ec2, tgw: str, tag: str) -> str:
    rt = ec2.create_transit_gateway_route_table(
        TransitGatewayId=tgw, TagSpecifications=_name(tag, "transit-gateway-route-table"))[
        "TransitGatewayRouteTable"]["TransitGatewayRouteTableId"]
    ctx.on_cleanup(lambda: _delete_with_retry(
        lambda: ec2.delete_transit_gateway_route_table(TransitGatewayRouteTableId=rt),
        gone=("InvalidRouteTableID.NotFound",)))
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
        _delete_with_retry(lambda: ec2.delete_transit_gateway_vpc_attachment(
            TransitGatewayAttachmentId=att), gone=("InvalidTransitGatewayAttachmentID.NotFound",))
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
