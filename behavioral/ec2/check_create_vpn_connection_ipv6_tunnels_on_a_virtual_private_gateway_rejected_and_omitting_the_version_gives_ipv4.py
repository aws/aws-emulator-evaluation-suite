"""create-vpn-connection-ipv6-tunnels-on-a-virtual-private-gateway-rejected-and-omitting-the-version-gives-ipv4."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-vpn-connection-ipv6-tunnels-on-a-virtual-private-gateway-rejected-and-omitting-the-version-gives-ipv4"
GROUP = "vpn"
SERVICES = ["ec2"]

_LINK_LOCAL = ipaddress.ip_network("169.254.0.0/16")
_RESERVED = {ipaddress.ip_network(c) for c in (
    "169.254.0.0/30", "169.254.1.0/30", "169.254.2.0/30", "169.254.3.0/30",
    "169.254.4.0/30", "169.254.5.0/30", "169.254.169.252/30")}


def _spec(rtype: str) -> list:
    return [{"ResourceType": rtype, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]


def _wait(read, done, what: str, *, budget_s: float = 300.0):
    """Poll ``read()`` until ``done(value)``; raises naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _delete_gateway(undo, not_found: str):
    """Delete a gateway; IncorrectState means a connection still holds it, so back off and retry."""

    def run_undo() -> None:
        pause = 2.0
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
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return run_undo


def _connections_of(ec2, cgw: str) -> list:
    """Connections on ``cgw`` that are not deleted."""
    found = ec2.describe_vpn_connections(
        Filters=[{"Name": "customer-gateway-id", "Values": [cgw]}]
    )["VpnConnections"]
    return [c for c in found if c["State"] != "deleted"]


def _remove_connection(ec2, conn_id: str):
    def run_undo() -> None:
        try:
            ec2.delete_vpn_connection(VpnConnectionId=conn_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidVpnConnectionID.NotFound":
                raise
            return
        _wait(lambda: ec2.describe_vpn_connections(VpnConnectionIds=[conn_id])["VpnConnections"][0]["State"],
              lambda s: s == "deleted", "VPN connection deleted", budget_s=480.0)

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """IPv6 tunnel traffic is refused for a VPN connection on a virtual private gateway, and the
    same request without TunnelInsideIpVersion creates IPv4 tunnels with link-local inside /30s.

    Reference: https://docs.aws.amazon.com/vpn/latest/s2svpn/ipv4-ipv6.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_VpnConnectionOptionsSpecification.html
    """
    ec2 = ctx.client("ec2")

    cgw = ec2.create_customer_gateway(
        Type="ipsec.1", BgpAsn=65157, IpAddress="203.0.113.157",
        TagSpecifications=_spec("customer-gateway"),
    )["CustomerGateway"]["CustomerGatewayId"]
    ctx.on_cleanup(_delete_gateway(lambda: ec2.delete_customer_gateway(CustomerGatewayId=cgw),
                                   "InvalidCustomerGatewayID.NotFound"))
    assert re.fullmatch(r"cgw-[0-9a-f]+", cgw), f"the customer gateway id has an unexpected shape ({len(cgw)} chars)"

    vgw = ec2.create_vpn_gateway(Type="ipsec.1", TagSpecifications=_spec("vpn-gateway"))["VpnGateway"]["VpnGatewayId"]
    ctx.on_cleanup(_delete_gateway(lambda: ec2.delete_vpn_gateway(VpnGatewayId=vgw),
                                   "InvalidVpnGatewayID.NotFound"))
    assert re.fullmatch(r"vgw-[0-9a-f]+", vgw), f"the virtual private gateway id has an unexpected shape ({len(vgw)} chars)"
    _wait(lambda: ec2.describe_vpn_gateways(VpnGatewayIds=[vgw])["VpnGateways"][0]["State"],
          lambda s: s == "available", "virtual private gateway available")

    request = {"Type": "ipsec.1", "CustomerGatewayId": cgw, "VpnGatewayId": vgw,
               "TagSpecifications": _spec("vpn-connection")}
    try:
        accepted = ec2.create_vpn_connection(**request, Options={"TunnelInsideIpVersion": "ipv6"})
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        conn_id = accepted["VpnConnection"]["VpnConnectionId"]
        ctx.on_cleanup(_remove_connection(ec2, conn_id))
        raise AssertionError("an ipv6 tunnel connection on a virtual private gateway was accepted")
    want = ("InvalidParameterCombination",
            'Tunnel inside IP version "ipv6" is only available for VPN connections to a Transit Gateway')
    assert refused == want, f"ipv6 on a VGW was refused with {refused!r}, expected {want!r}"

    left = _connections_of(ec2, cgw)
    assert left == [], f"the refused request left {len(left)} connection(s) on the customer gateway"

    conn_id = ec2.create_vpn_connection(**request)["VpnConnection"]["VpnConnectionId"]
    ctx.on_cleanup(_remove_connection(ec2, conn_id))
    assert re.fullmatch(r"vpn-[0-9a-f]+", conn_id), f"the VPN connection id has an unexpected shape ({len(conn_id)} chars)"

    conn = _wait(
        lambda: ec2.describe_vpn_connections(VpnConnectionIds=[conn_id])["VpnConnections"][0],
        lambda c: len(c.get("Options", {}).get("TunnelOptions", [])) == 2,
        "two tunnels described",
    )
    version = conn["Options"].get("TunnelInsideIpVersion")
    assert version == "ipv4", f"omitting the option gave TunnelInsideIpVersion {version!r}, expected 'ipv4'"

    inside = []
    for tunnel in conn["Options"]["TunnelOptions"]:
        assert "TunnelInsideIpv6Cidr" not in tunnel, f"an ipv4 tunnel carries an IPv6 inside CIDR: {tunnel!r}"
        net = ipaddress.ip_network(tunnel["TunnelInsideCidr"])
        assert net.prefixlen == 30 and net.subnet_of(_LINK_LOCAL), f"inside CIDR {net} is not a /30 of 169.254.0.0/16"
        assert net not in _RESERVED, f"inside CIDR {net} is one AWS reserves"
        inside.append(net)
    assert inside[0] != inside[1], f"both tunnels were given the inside CIDR {inside[0]}"

    mine = [c["VpnConnectionId"] for c in _connections_of(ec2, cgw)]
    assert mine == [conn_id], f"the customer gateway holds {len(mine)} connection(s), expected the one created"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
