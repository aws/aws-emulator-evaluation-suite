"""vpn-connection-tunnel-inside-cidr-and-preshared-key-round-trip."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpn-connection-tunnel-inside-cidr-and-preshared-key-round-trip"
GROUP = "site-to-site-vpn"
SERVICES = ["ec2"]

_CIDRS = ["169.254.44.0/30", "169.254.44.4/30"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tagged(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _await(read, done, *, what: str, budget_s: float, pause_s: float = 2.0):
    """Read until ``done(value)`` holds; raise naming ``what`` otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s")
        time.sleep(pause_s)


def _connection(ec2, vpn_id: str) -> dict:
    return ec2.describe_vpn_connections(VpnConnectionIds=[vpn_id])["VpnConnections"][0]


def _pairs(connection: dict) -> set:
    opts = connection.get("Options", {}).get("TunnelOptions", [])
    return {(o.get("TunnelInsideCidr"), o.get("PreSharedKey")) for o in opts}


def _delete_vpn(ec2, vpn_id: str) -> None:
    try:
        ec2.delete_vpn_connection(VpnConnectionId=vpn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpnConnectionID.NotFound":
            raise
        return
    # The gateways are deleted after this, and refuse while the connection is still deleting.
    _await(lambda: _connection(ec2, vpn_id)["State"], lambda s: s == "deleted",
           what="the VPN connection reaching deleted", budget_s=900, pause_s=2.0)


def _delete_vgw(ec2, vgw_id: str) -> None:
    for attempt in range(8):
        try:
            ec2.delete_vpn_gateway(VpnGatewayId=vgw_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpnGatewayID.NotFound":
                return
            if code != "IncorrectState" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 30))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Inside CIDRs and pre-shared keys chosen per tunnel at creation are the ones the connection
    reports, and the generated device configuration uses those keys and the derived inside addresses.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-vpnopt-")
    # Keys are drawn per run: letters, digits, '.' and '_' only, 8 to 64 long, not starting with 0.
    tunnels = [(cidr, ctx.unique_name(f"Tunnel_{n}.")) for n, cidr in enumerate(_CIDRS, 1)]

    cgw_id = ec2.create_customer_gateway(
        Type="ipsec.1", BgpAsn=65010, PublicIp="203.0.113.44",
        TagSpecifications=_tagged("customer-gateway", name))["CustomerGateway"]["CustomerGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_customer_gateway(CustomerGatewayId=cgw_id),
                             "InvalidCustomerGatewayID.NotFound"))
    vgw_id = ec2.create_vpn_gateway(
        Type="ipsec.1", TagSpecifications=_tagged("vpn-gateway", name))["VpnGateway"]["VpnGatewayId"]
    ctx.on_cleanup(lambda: _delete_vgw(ec2, vgw_id))
    _await(lambda: ec2.describe_vpn_gateways(VpnGatewayIds=[vgw_id])["VpnGateways"][0]["State"],
           lambda s: s == "available", what="the virtual private gateway available", budget_s=300)

    created = ec2.create_vpn_connection(
        Type="ipsec.1", CustomerGatewayId=cgw_id, VpnGatewayId=vgw_id,
        Options={"StaticRoutesOnly": True,
                 "TunnelOptions": [{"TunnelInsideCidr": c, "PreSharedKey": k} for c, k in tunnels]},
        TagSpecifications=_tagged("vpn-connection", name))["VpnConnection"]
    vpn_id = created["VpnConnectionId"]
    ctx.on_cleanup(lambda: _delete_vpn(ec2, vpn_id))

    want = set(tunnels)
    got = _pairs(created)
    assert got == want, (
        f"CreateVpnConnection echoed inside CIDRs {sorted(str(c) for c, _ in got)!r} with "
        f"{len(got & want)} of {len(want)} (CIDR, key) pairs as chosen"
    )

    ready = _await(lambda: _connection(ec2, vpn_id), lambda c: c["State"] == "available",
                   what="the VPN connection available", budget_s=1200, pause_s=2.0)
    read_back = _await(lambda: _connection(ec2, vpn_id), lambda c: _pairs(c) == want,
                       what="DescribeVpnConnections reporting both chosen tunnel options",
                       budget_s=300)
    outside = sorted(o["OutsideIpAddress"] for o in read_back["Options"]["TunnelOptions"])
    assert len(set(outside)) == 2, f"expected two distinct tunnel outside addresses, got {len(set(outside))}"
    assert ready["Options"]["StaticRoutesOnly"] is True, (
        f"StaticRoutesOnly read back as {ready['Options'].get('StaticRoutesOnly')!r}"
    )

    generic = [d for d in ec2.get_vpn_connection_device_types()["VpnConnectionDeviceTypes"]
               if d.get("Vendor") == "Generic"]
    assert generic, "no Generic vendor among the VPN connection device types"
    config = ec2.get_vpn_connection_device_sample_configuration(
        VpnConnectionId=vpn_id, VpnConnectionDeviceTypeId=generic[0]["VpnConnectionDeviceTypeId"],
    )["VpnConnectionDeviceSampleConfiguration"]
    for cidr, key in tunnels:
        hosts = [str(h) for h in ipaddress.ip_network(cidr).hosts()]
        assert key in config, f"the device configuration lacks the key chosen for tunnel {cidr}"
        for host in hosts:
            assert host in config, (
                f"the device configuration lacks inside address {host} derived from {cidr}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
