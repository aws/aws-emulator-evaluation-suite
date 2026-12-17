"""one-tunnel-moved-to-secrets-manager-storage-leaves-the-other-key-standard."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "one-tunnel-moved-to-secrets-manager-storage-leaves-the-other-key-standard"
GROUP = "vpn-psk-storage"
SERVICES = ["ec2", "secretsmanager"]

# The documented pre-shared key alphabet: 8-64 letters, digits, periods and underscores, no leading 0.
_PSK_SHAPE = re.compile(r"[A-Za-z1-9._][A-Za-z0-9._]{7,63}")


def _shaped(value: str, pattern: str, what: str) -> str:
    """Return ``value`` once it fullmatches the documented id or ARN form for ``what``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"the {what} ({len(value or '')} characters) is not of the form {pattern!r}")
    return value


def _wait_for(ctx, read, ok, label: str, ceiling_s: float):
    """Read until ``ok(value)``; raise with the last value once the ceiling or the budget is spent."""
    left = ctx.time_left()
    span = ceiling_s if left is None else max(5.0, min(ceiling_s, left - 60.0))
    stop = time.monotonic() + span
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label} did not happen within {span:.0f}s; last read {value!r}")
        time.sleep(2)


def _ignore_missing(undo, *gone: str):
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return call


def _spec(kind: str, label: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]


def _vpn(ec2, vpn_id: str) -> dict:
    return ec2.describe_vpn_connections(VpnConnectionIds=[vpn_id])["VpnConnections"][0]


def _remove_vpn(ctx, ec2, vpn_id: str) -> None:
    """Delete the connection and wait for ``deleted``, so its gateways are free to go."""
    # A connection still applying a tunnel change is waited out before the delete.
    state = _wait_for(ctx, lambda: _vpn(ec2, vpn_id)["State"],
                      lambda s: s in ("available", "deleting", "deleted"),
                      "VPN connection settling before deletion", 900)
    if state == "available":
        ec2.delete_vpn_connection(VpnConnectionId=vpn_id)
    _wait_for(ctx, lambda: _vpn(ec2, vpn_id)["State"], lambda s: s == "deleted",
              "VPN connection deletion", 600)


def _remove_vgw(ec2, vgw_id: str) -> None:
    """The gateway refuses deletion (IncorrectState) for a while after its connection is deleted."""
    for attempt in range(10):
        try:
            ec2.delete_vpn_gateway(VpnGatewayId=vgw_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpnGatewayID.NotFound":
                return
            if code != "IncorrectState" or attempt == 9:
                raise
            time.sleep(min(3 * 2 ** attempt, 40))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Moving one tunnel's pre-shared key to Secrets Manager storage stores that key in a new
    s2svpn secret keyed by its outside address, while the other tunnel's AWS-generated key stays.

    Reference: https://docs.aws.amazon.com/vpn/latest/s2svpn/enhanced-security-storage.html
    """
    ec2, sm = ctx.client("ec2"), ctx.client("secretsmanager")
    label = ctx.unique_name("sim2real-xsvc-pskmove-")
    h = hashlib.sha256(label.encode()).digest()
    # A per-run peer address and ASN: an identical pair would return another run's gateway.
    peer = f"203.0.113.{5 + h[0] % 245}"
    asn = 65000 + int.from_bytes(h[1:3], "big") % 500
    mine = "M" + hashlib.sha256(h).hexdigest()[:30]

    cgw = ec2.create_customer_gateway(
        Type="ipsec.1", PublicIp=peer, BgpAsn=asn,
        TagSpecifications=_spec("customer-gateway", label))["CustomerGateway"]["CustomerGatewayId"]
    ctx.on_cleanup(_ignore_missing(lambda: ec2.delete_customer_gateway(CustomerGatewayId=cgw),
                                   "InvalidCustomerGatewayID.NotFound"))
    _shaped(cgw, r"cgw-[0-9a-f]{8,17}", "customer gateway id")
    vgw = ec2.create_vpn_gateway(
        Type="ipsec.1", TagSpecifications=_spec("vpn-gateway", label))["VpnGateway"]["VpnGatewayId"]
    ctx.on_cleanup(lambda: _remove_vgw(ec2, vgw))
    _shaped(vgw, r"vgw-[0-9a-f]{8,17}", "virtual private gateway id")
    _wait_for(ctx, lambda: ec2.describe_vpn_gateways(VpnGatewayIds=[vgw])["VpnGateways"][0]["State"],
              lambda s: s == "available", "virtual private gateway availability", 240)

    # The first tunnel is given a key; the second is left for AWS to generate one.
    vpn_id = ec2.create_vpn_connection(
        Type="ipsec.1", CustomerGatewayId=cgw, VpnGatewayId=vgw,
        Options={"StaticRoutesOnly": True, "TunnelOptions": [{"PreSharedKey": mine}, {}]},
        TagSpecifications=_spec("vpn-connection", label))["VpnConnection"]["VpnConnectionId"]
    ctx.on_cleanup(lambda: _remove_vpn(ctx, ec2, vpn_id))
    _shaped(vpn_id, r"vpn-[0-9a-f]{8,17}", "VPN connection id")

    before = _wait_for(ctx, lambda: _vpn(ec2, vpn_id), lambda c: c["State"] == "available",
                       "VPN connection availability", 900)
    assert "PreSharedKeyArn" not in before, "a Standard-storage connection reports a key secret"
    tunnels = before["Options"]["TunnelOptions"]
    assert len(tunnels) == 2, f"the connection reports {len(tunnels)} tunnel(s), expected 2"
    given = [t for t in tunnels if t.get("PreSharedKey") == mine]
    others = [t for t in tunnels if t.get("PreSharedKey") != mine]
    assert len(given) == 1 and len(others) == 1, (
        f"{len(given)} tunnel(s) carry the given key; expected exactly one of the two")
    moved_ip = given[0]["OutsideIpAddress"]
    kept_ip = others[0]["OutsideIpAddress"]
    generated = others[0].get("PreSharedKey", "")
    assert _PSK_SHAPE.fullmatch(generated), (
        f"the AWS-generated key ({len(generated)} characters) breaks the documented key alphabet")

    ec2.modify_vpn_tunnel_options(
        VpnConnectionId=vpn_id, VpnTunnelOutsideIpAddress=moved_ip, TunnelOptions={},
        PreSharedKeyStorage="SecretsManager")
    after = _wait_for(ctx, lambda: _vpn(ec2, vpn_id),
                      lambda c: c["State"] == "available" and "PreSharedKeyArn" in c,
                      "the tunnel's move to Secrets Manager storage", 900)

    by_ip = {t["OutsideIpAddress"]: t for t in after["Options"]["TunnelOptions"]}
    assert sorted(by_ip) == sorted([moved_ip, kept_ip]), (
        f"the tunnels' outside addresses changed: {sorted(by_ip)!r}")
    assert "PreSharedKey" not in by_ip[moved_ip], (
        "the moved tunnel's key is still returned by the VPN service")
    assert by_ip[kept_ip].get("PreSharedKey") == generated, (
        "the tunnel left on Standard storage no longer returns its generated key")

    secret_arn = _shaped(
        after["PreSharedKeyArn"],
        rf"arn:aws[a-z-]*:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:.+",
        "pre-shared key secret ARN")
    meta = sm.describe_secret(SecretId=secret_arn)
    assert meta.get("OwningService") == "s2svpn", (
        f"the key secret's OwningService is {meta.get('OwningService')!r}, expected 's2svpn'")
    stored = json.loads(sm.get_secret_value(SecretId=secret_arn)["SecretString"])
    assert sorted(stored) == [moved_ip], (
        f"the secret holds entries for {sorted(stored)!r}, expected only the moved tunnel")
    assert stored[moved_ip] == mine, (
        "the secret's entry for the moved tunnel is not the key that tunnel was given")

    _remove_vpn(ctx, ec2, vpn_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
