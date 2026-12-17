"""tunnel-key-with-a-leading-zero-never-reaches-the-key-secret-rejected."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tunnel-key-with-a-leading-zero-never-reaches-the-key-secret-rejected"
GROUP = "vpn-psk-storage"
SERVICES = ["ec2", "secretsmanager"]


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


def _refused(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _shaped(value: str, pattern: str, what: str) -> str:
    """Return ``value`` once it fullmatches the documented id or ARN form for ``what``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"the {what} ({len(value or '')} characters) is not of the form {pattern!r}")
    return value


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A tunnel key starting with 0 is refused by ModifyVpnTunnelOptions and never reaches the
    Secrets Manager secret holding the connection's keys; a legal key sent the same way does.

    Reference: https://docs.aws.amazon.com/vpn/latest/s2svpn/VPNTunnels.html
    """
    ec2, sm = ctx.client("ec2"), ctx.client("secretsmanager")
    label = ctx.unique_name("sim2real-xsvc-pskzero-")
    h = hashlib.sha256(label.encode()).digest()
    # A per-run peer address and ASN: an identical pair would return another run's gateway.
    peer = f"198.51.100.{5 + h[0] % 245}"
    asn = 65500 + int.from_bytes(h[1:3], "big") % 500
    tail = hashlib.sha256(h).hexdigest()[:27]
    refused_key, legal_key = "0" + tail, "K" + tail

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

    vpn_id = ec2.create_vpn_connection(
        Type="ipsec.1", CustomerGatewayId=cgw, VpnGatewayId=vgw,
        PreSharedKeyStorage="SecretsManager", Options={"StaticRoutesOnly": True},
        TagSpecifications=_spec("vpn-connection", label))["VpnConnection"]["VpnConnectionId"]
    ctx.on_cleanup(lambda: _remove_vpn(ctx, ec2, vpn_id))
    _shaped(vpn_id, r"vpn-[0-9a-f]{8,17}", "VPN connection id")
    conn = _wait_for(ctx, lambda: _vpn(ec2, vpn_id), lambda c: c["State"] == "available",
                     "VPN connection availability", 900)
    secret_arn = _shaped(
        conn.get("PreSharedKeyArn"),
        rf"arn:aws[a-z-]*:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:.+",
        "pre-shared key secret ARN")
    first_ip = conn["Options"]["TunnelOptions"][0]["OutsideIpAddress"]
    original = json.loads(sm.get_secret_value(SecretId=secret_arn)["SecretString"])
    assert first_ip in original, "the key secret has no entry for the connection's first tunnel"

    got = _refused(lambda: ec2.modify_vpn_tunnel_options(
        VpnConnectionId=vpn_id, VpnTunnelOutsideIpAddress=first_ip,
        TunnelOptions={"PreSharedKey": refused_key}))
    assert got == ("InvalidParameterValue", "Value for parameter PreSharedKey is invalid."), (
        f"a key starting with 0 drew {got!r}")
    unchanged = json.loads(sm.get_secret_value(SecretId=secret_arn)["SecretString"])
    assert unchanged == original, "the refused key change still changed the key secret"

    ec2.modify_vpn_tunnel_options(
        VpnConnectionId=vpn_id, VpnTunnelOutsideIpAddress=first_ip,
        TunnelOptions={"PreSharedKey": legal_key})
    updated = _wait_for(
        ctx, lambda: json.loads(sm.get_secret_value(SecretId=secret_arn)["SecretString"]),
        lambda v: v.get(first_ip) == legal_key, "the legal key reaching the secret", 900)
    assert {k: v for k, v in updated.items() if k != first_ip} == {
        k: v for k, v in original.items() if k != first_ip}, (
        "changing the first tunnel's key also changed another tunnel's entry")
    # Read again once the legal key has landed: a refused key applied late would show here.
    settled = json.loads(sm.get_secret_value(SecretId=secret_arn)["SecretString"])
    assert refused_key not in settled.values(), "the refused key reached the key secret late"
    assert settled.get(first_ip) == legal_key, (
        "the first tunnel's entry no longer holds the legal key once it has landed")

    _remove_vpn(ctx, ec2, vpn_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
