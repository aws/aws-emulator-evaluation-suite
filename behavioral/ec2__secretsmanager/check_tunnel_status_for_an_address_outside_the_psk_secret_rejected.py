"""tunnel-status-for-an-address-outside-the-psk-secret-rejected."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tunnel-status-for-an-address-outside-the-psk-secret-rejected"
GROUP = "vpn-psk-storage"
SERVICES = ["ec2", "secretsmanager"]

# An RFC 5737 address that no tunnel of an AWS VPN connection is given as its outside address.
_FOREIGN_OUTSIDE_IP = "192.0.2.1"


def _until(ctx, read, done, what: str, cap_s: float):
    """Read until ``done`` holds, bounded by ``cap_s`` and the check's remaining time."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    end = time.monotonic() + limit
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what}: last read {value!r} after {limit:.0f}s")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise
    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call was accepted: {got!r}")


def _tagged(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _drop_vpn_gateway(ec2, gateway_id: str) -> None:
    """DeleteVpnGateway answers IncorrectState until a deleted connection releases the gateway."""
    for attempt in range(10):
        try:
            ec2.delete_vpn_gateway(VpnGatewayId=gateway_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpnGatewayID.NotFound":
                return
            if code != "IncorrectState" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))


def _connection_state(ec2, vpn_id: str) -> str:
    return ec2.describe_vpn_connections(VpnConnectionIds=[vpn_id])["VpnConnections"][0]["State"]


def _drop_connection(ctx, ec2, vpn_id: str) -> None:
    if _connection_state(ec2, vpn_id) != "deleted":
        ec2.delete_vpn_connection(VpnConnectionId=vpn_id)
    _until(ctx, lambda: _connection_state(ec2, vpn_id), lambda s: s == "deleted",
           "VPN connection deletion", 400)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A VPN storing its pre-shared keys in Secrets Manager keys that secret by each tunnel's outside
    address; GetActiveVpnTunnelStatus answers those addresses and refuses one outside the secret.

    Reference: https://docs.aws.amazon.com/vpn/latest/s2svpn/enhanced-security.html
    """
    ec2, sm = ctx.client("ec2"), ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-xsvc-vpnpsk-")
    digest = hashlib.sha256(name.encode()).hexdigest()
    seed = int(digest, 16)
    # A per-run customer gateway address and ASN, so concurrent runs never share one gateway.
    peer_ip = f"198.51.100.{10 + seed % 240}"
    asn = 64512 + (seed // 240) % 1000
    keys = [f"k{digest[:24]}", f"k{digest[24:48]}"]

    gateway = ec2.create_customer_gateway(
        BgpAsn=asn, PublicIp=peer_ip, Type="ipsec.1",
        TagSpecifications=_tagged("customer-gateway", name))["CustomerGateway"]["CustomerGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_customer_gateway(CustomerGatewayId=gateway),
                             "InvalidCustomerGatewayID.NotFound"))
    vgw = ec2.create_vpn_gateway(
        Type="ipsec.1", TagSpecifications=_tagged("vpn-gateway", name))["VpnGateway"]["VpnGatewayId"]
    ctx.on_cleanup(lambda: _drop_vpn_gateway(ec2, vgw))
    _until(ctx, lambda: ec2.describe_vpn_gateways(VpnGatewayIds=[vgw])["VpnGateways"][0]["State"],
           lambda s: s == "available", "virtual private gateway becoming available", 180)

    vpn_id = ec2.create_vpn_connection(
        CustomerGatewayId=gateway, VpnGatewayId=vgw, Type="ipsec.1",
        PreSharedKeyStorage="SecretsManager",
        Options={"StaticRoutesOnly": True,
                 "TunnelOptions": [{"PreSharedKey": keys[0]}, {"PreSharedKey": keys[1]}]},
        TagSpecifications=_tagged("vpn-connection", name))["VpnConnection"]["VpnConnectionId"]
    ctx.on_cleanup(lambda: _drop_connection(ctx, ec2, vpn_id))

    conn = _until(ctx, lambda: ec2.describe_vpn_connections(
        VpnConnectionIds=[vpn_id])["VpnConnections"][0],
        lambda c: c["State"] == "available", "VPN connection becoming available", 900)
    tunnels = conn["Options"]["TunnelOptions"]
    outside = [t["OutsideIpAddress"] for t in tunnels]
    assert len(outside) == 2, f"the connection lists {len(outside)} tunnel(s)"
    assert [("PreSharedKey" in t) for t in tunnels] == [False, False], (
        "DescribeVpnConnections still returns a tunnel PreSharedKey with Secrets Manager storage")
    secret_arn = conn["PreSharedKeyArn"]

    described = sm.describe_secret(SecretId=secret_arn)
    assert described["OwningService"] == "s2svpn", (
        f"the pre-shared key secret is owned by {described.get('OwningService')!r}")
    assert described["Name"].startswith(f"s2svpn!{vpn_id}-"), (
        "the pre-shared key secret's name does not start with the s2svpn prefix and the "
        f"connection id: {len(described['Name'])} characters")
    stored = json.loads(sm.get_secret_value(SecretId=secret_arn)["SecretString"])
    assert sorted(stored) == sorted(outside), (
        f"the secret is keyed by {sorted(stored)!r}, the tunnels' outside addresses are "
        f"{sorted(outside)!r}")
    assert sorted(stored.values()) == sorted(keys), (
        "the secret does not hold each given pre-shared key under exactly one outside address")

    for ip in outside:
        status = ec2.get_active_vpn_tunnel_status(
            VpnConnectionId=vpn_id, VpnTunnelOutsideIpAddress=ip)["ActiveVpnTunnelStatus"]
        # No IKE peer ever answers, so only the provisioning state is reported.
        assert status == {"ProvisioningStatus": "available"}, (
            f"GetActiveVpnTunnelStatus for tunnel {ip} answered {status!r}")

    assert _FOREIGN_OUTSIDE_IP not in stored, "the documentation address is a tunnel address"
    got = _refusal(lambda: ec2.get_active_vpn_tunnel_status(
        VpnConnectionId=vpn_id, VpnTunnelOutsideIpAddress=_FOREIGN_OUTSIDE_IP))
    assert got == ("InvalidParameter", (
        f"Parameter vpnTunnelOutsideIpAddress={_FOREIGN_OUTSIDE_IP} does not correspond to either "
        "of this VPN's Tunnel Outside IP Addresses.")), f"the foreign address drew {got!r}"

    again = json.loads(sm.get_secret_value(SecretId=secret_arn)["SecretString"])
    assert again == stored, "the refused status call changed the pre-shared key secret"

    # Deleting the connection removes the secret its keys were stored in.
    _drop_connection(ctx, ec2, vpn_id)
    last = _until(ctx, lambda: _secret_read(sm, secret_arn), lambda r: r[0] != "described",
                  "the pre-shared key secret's removal after the connection's deletion", 300)
    assert last == ("ResourceNotFoundException",
                    "Secrets Manager can't find the specified secret."), (
        f"reading the deleted connection's secret answered {last!r}")


def _secret_read(sm, secret_arn: str) -> tuple:
    """``(code, message)`` of DescribeSecret's refusal, or ``("described", name)`` while it answers."""
    try:
        return "described", sm.describe_secret(SecretId=secret_arn)["Name"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
