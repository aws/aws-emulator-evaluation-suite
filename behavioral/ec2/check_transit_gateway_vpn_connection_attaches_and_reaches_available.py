"""transit-gateway-vpn-connection-attaches-and-reaches-available."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-vpn-connection-attaches-and-reaches-available"
GROUP = "site-to-site-vpn"
SERVICES = ["ec2"]


def _tagspec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK},
                                            {"Key": "Name", "Value": name}]}]


def _wait(read, done, what: str, budget_s: float):
    """Read until ``done(value)``, backing off from 2 s; raise naming the last value at ``budget_s``."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
        value = read()
    return value


def _budget(ctx, want: float, reserve: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(30.0, min(want, left - reserve))


def _vpn(ec2, vpn_id: str) -> dict:
    found = ec2.describe_vpn_connections(VpnConnectionIds=[vpn_id])["VpnConnections"]
    assert len(found) == 1, f"DescribeVpnConnections returned {len(found)} connections"
    return found[0]


def _tgw_state(ec2, tgw_id: str) -> str:
    try:
        found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidTransitGatewayID.NotFound":
            return "deleted"
        raise
    return found[0]["State"] if found else "deleted"


def _attachments(ec2, vpn_id: str) -> list:
    pages = ec2.get_paginator("describe_transit_gateway_attachments").paginate(
        Filters=[{"Name": "resource-id", "Values": [vpn_id]}])
    return [a for page in pages for a in page["TransitGatewayAttachments"]]


def _remove_vpn(ec2, vpn_id: str) -> None:
    """Delete the connection and wait until it reads deleted, so its gateways can go."""
    try:
        if _vpn(ec2, vpn_id)["State"] != "deleted":
            ec2.delete_vpn_connection(VpnConnectionId=vpn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpnConnectionID.NotFound":
            return
        raise
    _wait(lambda: _vpn(ec2, vpn_id)["State"], lambda s: s == "deleted", "vpn deleted", 600)


def _remove_tgw(ec2, tgw_id: str) -> None:
    if _tgw_state(ec2, tgw_id) in ("deleted", "deleting"):
        return
    for attempt in range(8):
        try:
            ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidTransitGatewayID.NotFound":
                return
            if exc.response["Error"]["Code"] != "IncorrectState" or attempt == 7:
                raise
            time.sleep(min(5 * 2 ** attempt, 60))


def _remove_cgw(ec2, cgw_id: str) -> None:
    """Delete the customer gateway, waiting out a connection that still holds it."""
    for attempt in range(8):
        try:
            ec2.delete_customer_gateway(CustomerGatewayId=cgw_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidCustomerGatewayID.NotFound":
                return
            if code != "IncorrectState" or attempt == 7:
                raise
        time.sleep(min(5 * 2 ** attempt, 60))


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A VPN connection on a transit gateway becomes available with default options and two
    tunnels, appears as the gateway's vpn attachment, and both end deleted.

    Reference: https://docs.aws.amazon.com/vpn/latest/s2svpn/create-tgw-cli-api.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-tgwvpn-")
    # CreateCustomerGateway returns an existing gateway for the same address and ASN, so both
    # derive from this run's unique name to keep the gateway the check's own.
    seed = hashlib.sha256(name.encode()).digest()
    cgw_ip = f"203.0.113.{10 + seed[0] % 240}"
    cgw_asn = 64512 + int.from_bytes(seed[1:3], "big") % 1000

    tgw = ec2.create_transit_gateway(
        Description=name, TagSpecifications=_tagspec("transit-gateway", name))["TransitGateway"]
    tgw_id = tgw["TransitGatewayId"]
    ctx.on_cleanup(lambda: _remove_tgw(ec2, tgw_id))
    assert re.fullmatch(r"tgw-[0-9a-f]{8,17}", tgw_id), f"transit gateway id {tgw_id!r}"

    cgw = ec2.create_customer_gateway(
        Type="ipsec.1", PublicIp=cgw_ip, BgpAsn=cgw_asn,
        TagSpecifications=_tagspec("customer-gateway", name))["CustomerGateway"]
    cgw_id = cgw["CustomerGatewayId"]
    ctx.on_cleanup(lambda: _remove_cgw(ec2, cgw_id))
    assert re.fullmatch(r"cgw-[0-9a-f]{8,17}", cgw_id), f"customer gateway id {cgw_id!r}"
    assert cgw["IpAddress"] == cgw_ip, f"customer gateway address {cgw.get('IpAddress')!r}"

    _wait(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "available", "transit gateway available",
          _budget(ctx, 600, 900))

    created = ec2.create_vpn_connection(
        Type="ipsec.1", CustomerGatewayId=cgw_id, TransitGatewayId=tgw_id,
        TagSpecifications=_tagspec("vpn-connection", name))["VpnConnection"]
    vpn_id = created["VpnConnectionId"]
    ctx.on_cleanup(lambda: _remove_vpn(ec2, vpn_id))
    assert re.fullmatch(r"vpn-[0-9a-f]{8,17}", vpn_id), f"vpn connection id {vpn_id!r}"
    assert created["State"] in ("pending", "available"), f"create answered State {created['State']!r}"
    assert created["TransitGatewayId"] == tgw_id, f"create named {created.get('TransitGatewayId')!r}"
    assert created["CustomerGatewayId"] == cgw_id, f"create named {created.get('CustomerGatewayId')!r}"
    assert created["Category"] == "VPN", f"create answered Category {created.get('Category')!r}"
    assert "VpnGatewayId" not in created, f"a transit gateway connection named {created['VpnGatewayId']!r}"

    ready = _wait(lambda: _vpn(ec2, vpn_id), lambda v: v["State"] == "available",
                  "vpn connection available", _budget(ctx, 900, 600))
    options = ready["Options"]
    assert options["StaticRoutesOnly"] is False, f"StaticRoutesOnly {options.get('StaticRoutesOnly')!r}"
    assert options["EnableAcceleration"] is False, f"EnableAcceleration {options.get('EnableAcceleration')!r}"
    assert options["TunnelInsideIpVersion"] == "ipv4", (
        f"TunnelInsideIpVersion {options.get('TunnelInsideIpVersion')!r}"
    )
    assert options["LocalIpv4NetworkCidr"] == "0.0.0.0/0", (
        f"LocalIpv4NetworkCidr {options.get('LocalIpv4NetworkCidr')!r}"
    )
    tunnels = options["TunnelOptions"]
    outside = {t["OutsideIpAddress"] for t in tunnels}
    assert len(tunnels) == 2 and len(outside) == 2, f"expected two distinct tunnels, got {outside!r}"
    telemetry = {t["OutsideIpAddress"] for t in ready["VgwTelemetry"]}
    assert telemetry == outside, f"tunnel telemetry covers {telemetry!r}, tunnels are {outside!r}"

    attached = _wait(lambda: _attachments(ec2, vpn_id),
                     lambda a: len(a) == 1 and a[0]["State"] == "available",
                     "vpn attachment available", _budget(ctx, 300, 500))[0]
    assert attached["TransitGatewayId"] == tgw_id, f"attachment on {attached.get('TransitGatewayId')!r}"
    assert attached["ResourceType"] == "vpn", f"attachment ResourceType {attached.get('ResourceType')!r}"
    assert attached["ResourceOwnerId"] == ctx.account, "attachment owner is not this account"
    assert re.fullmatch(r"tgw-attach-[0-9a-f]{8,17}", attached["TransitGatewayAttachmentId"]), (
        f"attachment id {attached.get('TransitGatewayAttachmentId')!r}"
    )

    ec2.delete_vpn_connection(VpnConnectionId=vpn_id)
    gone = _wait(lambda: _vpn(ec2, vpn_id), lambda v: v["State"] == "deleted",
                 "vpn connection deleted", _budget(ctx, 600, 240))
    assert gone["TransitGatewayId"] == tgw_id, f"deleted connection names {gone.get('TransitGatewayId')!r}"
    _wait(lambda: _attachments(ec2, vpn_id),
          lambda a: all(x["State"] == "deleted" for x in a),
          "vpn attachment deleted", _budget(ctx, 300, 180))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
