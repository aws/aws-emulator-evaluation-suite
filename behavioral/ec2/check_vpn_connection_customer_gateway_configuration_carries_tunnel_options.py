"""vpn-connection-customer-gateway-configuration-carries-tunnel-options."""
from __future__ import annotations

import hashlib
import ipaddress
import re
import time
import xml.etree.ElementTree as ET

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpn-connection-customer-gateway-configuration-carries-tunnel-options"
GROUP = "site-to-site-vpn"
SERVICES = ["ec2"]

_CGW_IP = "198.51.100.77"
_CGW_ASN = 65010
_AMAZON_ASN = 64620
_INSIDE = ["169.254.44.0/30", "169.254.45.4/30"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gateway_delete(undo, not_found: str):
    """Delete a gateway, waiting out IncorrectState while a deleted connection still holds it."""

    def run_undo() -> None:
        delay = 2.0
        for attempt in range(10):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == not_found:
                    return
                if code != "IncorrectState" or attempt == 9:
                    raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)

    return run_undo


def _wait_for(read, done, what: str, ctx, cap_s: float = 900.0):
    """Poll ``read()`` until ``done`` holds on its result; raise naming ``what`` on timeout."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    deadline = time.monotonic() + cap
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {cap:.0f}s; last read {last!r}")
        time.sleep(2)


def _tunnels(xml_text: str) -> dict:
    """Parse the native XML into the connection id and one fact tuple per IPsec tunnel."""
    root = ET.fromstring(xml_text)
    assert root.tag == "vpn_connection", f"the configuration root element is {root.tag!r}"
    facts = []
    for t in root.findall("ipsec_tunnel"):
        facts.append({
            "cgw_outside": t.findtext("customer_gateway/tunnel_outside_address/ip_address"),
            "cgw_inside": t.findtext("customer_gateway/tunnel_inside_address/ip_address"),
            "cgw_asn": t.findtext("customer_gateway/bgp/asn"),
            "vgw_outside": t.findtext("vpn_gateway/tunnel_outside_address/ip_address"),
            "vgw_inside": t.findtext("vpn_gateway/tunnel_inside_address/ip_address"),
            "vgw_asn": t.findtext("vpn_gateway/bgp/asn"),
            "psk": t.findtext("ike/pre_shared_key"),
        })
    return {
        "id": root.get("id"),
        "cgw": root.findtext("customer_gateway_id"),
        "vgw": root.findtext("vpn_gateway_id"),
        "type": root.findtext("vpn_connection_type"),
        "tunnels": facts,
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A VPN connection's CustomerGatewayConfiguration XML carries the tunnel options it was made with:
    the derived inside addresses, the pre-shared keys, both ASNs and the outside addresses
    DescribeVpnConnections reports; a deleted connection no longer carries the configuration.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateVpnConnection.html
    Reference: https://docs.aws.amazon.com/vpn/latest/s2svpn/SetUpVPNConnections.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-vpncfg-")
    # Pre-shared keys derive from the run's unique name: 8-64 of [A-Za-z0-9._], not starting with 0.
    psks = [f"k{hashlib.sha256(f'{name}/{i}'.encode()).hexdigest()[:30]}" for i in range(2)]

    cgw_id = ec2.create_customer_gateway(
        BgpAsn=_CGW_ASN,
        IpAddress=_CGW_IP,
        Type="ipsec.1",
        TagSpecifications=[{"ResourceType": "customer-gateway", "Tags": [{"Key": "sim2real", "Value": "1"}, {"Key": "Name", "Value": name}]}],
    )["CustomerGateway"]["CustomerGatewayId"]
    ctx.on_cleanup(_gateway_delete(lambda: ec2.delete_customer_gateway(CustomerGatewayId=cgw_id), "InvalidCustomerGatewayID.NotFound"))
    assert re.fullmatch(r"cgw-[0-9a-f]{8,17}", cgw_id), f"CreateCustomerGateway must return a cgw- id, got {cgw_id!r}"

    vgw_id = ec2.create_vpn_gateway(
        Type="ipsec.1",
        AmazonSideAsn=_AMAZON_ASN,
        TagSpecifications=[{"ResourceType": "vpn-gateway", "Tags": [{"Key": "sim2real", "Value": "1"}, {"Key": "Name", "Value": name}]}],
    )["VpnGateway"]["VpnGatewayId"]
    ctx.on_cleanup(_gateway_delete(lambda: ec2.delete_vpn_gateway(VpnGatewayId=vgw_id), "InvalidVpnGatewayID.NotFound"))
    assert re.fullmatch(r"vgw-[0-9a-f]{8,17}", vgw_id), f"CreateVpnGateway must return a vgw- id, got {vgw_id!r}"
    _wait_for(
        lambda: ec2.describe_vpn_gateways(VpnGatewayIds=[vgw_id])["VpnGateways"][0]["State"],
        lambda s: s == "available",
        "virtual private gateway available",
        ctx,
    )

    created = ec2.create_vpn_connection(
        Type="ipsec.1",
        CustomerGatewayId=cgw_id,
        VpnGatewayId=vgw_id,
        Options={
            "TunnelOptions": [
                {"TunnelInsideCidr": cidr, "PreSharedKey": psk} for cidr, psk in zip(_INSIDE, psks)
            ]
        },
        TagSpecifications=[{"ResourceType": "vpn-connection", "Tags": [{"Key": "sim2real", "Value": "1"}, {"Key": "Name", "Value": name}]}],
    )["VpnConnection"]
    vpn_id = created["VpnConnectionId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpn_connection(VpnConnectionId=vpn_id), "InvalidVpnConnectionID.NotFound"))
    assert re.fullmatch(r"vpn-[0-9a-f]{8,17}", vpn_id), f"CreateVpnConnection must return a vpn- id, got {vpn_id!r}"

    assert "CustomerGatewayConfiguration" in created, (
        f"the CreateVpnConnection response must carry CustomerGatewayConfiguration; keys were {sorted(created)!r}"
    )
    config = _tunnels(created["CustomerGatewayConfiguration"])
    head = {k: config[k] for k in ("id", "cgw", "vgw", "type")}
    assert head == {"id": vpn_id, "cgw": cgw_id, "vgw": vgw_id, "type": "ipsec.1"}, (
        f"the configuration must name this connection and its gateways, got {head!r}"
    )

    # Each requested /30 puts the AWS side on its first host and the customer side on its second.
    expected_inside = set()
    for cidr in _INSIDE:
        hosts = list(ipaddress.ip_network(cidr).hosts())
        expected_inside.add((str(hosts[0]), str(hosts[1])))
    tunnels = config["tunnels"]
    assert len(tunnels) == 2, f"the configuration must describe 2 IPsec tunnels, got {len(tunnels)}"
    inside = {(t["vgw_inside"], t["cgw_inside"]) for t in tunnels}
    assert inside == expected_inside, f"tunnel inside addresses must be {sorted(expected_inside)!r}, got {sorted(inside)!r}"
    outside_cgw = [t["cgw_outside"] for t in tunnels]
    assert outside_cgw == [_CGW_IP, _CGW_IP], f"both tunnels must use the customer gateway's address, got {outside_cgw!r}"
    asns = {(t["cgw_asn"], t["vgw_asn"]) for t in tunnels}
    assert asns == {(str(_CGW_ASN), str(_AMAZON_ASN))}, (
        f"BGP ASNs must be customer {_CGW_ASN} and Amazon {_AMAZON_ASN}, got {sorted(asns)!r}"
    )
    psk_by_inside = {t["vgw_inside"]: t["psk"] for t in tunnels}
    for cidr, psk in zip(_INSIDE, psks):
        aws_side = str(next(ipaddress.ip_network(cidr).hosts()))
        assert psk_by_inside.get(aws_side) == psk, (
            f"the tunnel on {cidr} must carry the pre-shared key it was created with (key value withheld)"
        )

    # An independent read reports the same outside addresses and options per tunnel.
    described = _wait_for(
        lambda: ec2.describe_vpn_connections(VpnConnectionIds=[vpn_id])["VpnConnections"][0],
        lambda c: c["State"] == "available" and len(c.get("Options", {}).get("TunnelOptions", [])) == 2,
        "VPN connection available",
        ctx,
    )
    options = {o["OutsideIpAddress"]: (o["TunnelInsideCidr"], o.get("PreSharedKey")) for o in described["Options"]["TunnelOptions"]}
    from_xml = {}
    for t in tunnels:
        net = ipaddress.ip_network(f"{t['vgw_inside']}/30", strict=False)
        from_xml[t["vgw_outside"]] = (str(net), t["psk"])
    assert sorted(options) == sorted(from_xml), (
        f"DescribeVpnConnections outside addresses {sorted(options)!r} must be the XML's {sorted(from_xml)!r}"
    )
    mismatched = [ip for ip in options if options[ip][0] != from_xml[ip][0] or options[ip][1] != from_xml[ip][1]]
    assert mismatched == [], f"tunnels whose inside CIDR or key differ between the XML and the read: {mismatched!r}"
    telemetry = sorted(v["OutsideIpAddress"] for v in described.get("VgwTelemetry", []))
    assert telemetry == sorted(from_xml), f"VgwTelemetry must list the XML's outside addresses, got {telemetry!r}"
    assert _tunnels(described["CustomerGatewayConfiguration"]) == config, (
        "the configuration DescribeVpnConnections returns must describe the same tunnels as the create response"
    )

    ec2.delete_vpn_connection(VpnConnectionId=vpn_id)
    gone = _wait_for(
        lambda: ec2.describe_vpn_connections(VpnConnectionIds=[vpn_id])["VpnConnections"][0],
        lambda c: c["State"] == "deleted",
        "VPN connection deleted",
        ctx,
    )
    assert "CustomerGatewayConfiguration" not in gone, (
        "a deleted VPN connection must no longer carry CustomerGatewayConfiguration"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
