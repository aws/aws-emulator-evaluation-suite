"""vpn-connection-without-acceleration-option-reads-back-unaccelerated."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpn-connection-without-acceleration-option-reads-back-unaccelerated"
GROUP = "vpn-connection-options"
SERVICES = ["ec2"]


def _until(read, done, what, limit_s=420.0):
    """Repeat ``read`` until ``done`` accepts it; raise with the last value when time runs out."""
    end = time.monotonic() + limit_s
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > end:
            raise AssertionError(f"{what} not observed within {limit_s:.0f} s; last read {last!r}")
        time.sleep(2)


def _release_gateway(undo, missing):
    """Delete a gateway, backing off while a just-deleted VPN connection still holds it."""
    pause = 2.0
    for attempt in range(10):
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == missing:
                return
            if code != "IncorrectState" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _vpn_state(ec2, vpn_id):
    rows = ec2.describe_vpn_connections(VpnConnectionIds=[vpn_id])["VpnConnections"]
    return rows[0]["State"] if rows else "deleted"


def _delete_vpn(ec2, vpn_id):
    """Delete the connection and wait until it is deleted, so its gateways can be released."""
    try:
        ec2.delete_vpn_connection(VpnConnectionId=vpn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpnConnectionID.NotFound":
            raise
    _until(lambda: _vpn_state(ec2, vpn_id), lambda s: s == "deleted", "VPN connection deleted")


def _tagged(kind, label):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A VPN connection created with no acceleration option reads back with EnableAcceleration false,
    the documented default.

    Reference: https://docs.aws.amazon.com/vpn/latest/s2svpn/accelerated-vpn.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-vpn-accel-")

    cgw_id = ec2.create_customer_gateway(
        Type="ipsec.1", BgpAsn=65010, PublicIp="198.51.100.27",
        TagSpecifications=_tagged("customer-gateway", label),
    )["CustomerGateway"]["CustomerGatewayId"]
    ctx.on_cleanup(lambda: _release_gateway(lambda: ec2.delete_customer_gateway(CustomerGatewayId=cgw_id),
                                            "InvalidCustomerGatewayID.NotFound"))
    assert re.fullmatch(r"cgw-[0-9a-f]{17}", cgw_id), f"CustomerGatewayId has an unexpected form: {cgw_id!r}"

    vgw_id = ec2.create_vpn_gateway(
        Type="ipsec.1", TagSpecifications=_tagged("vpn-gateway", label),
    )["VpnGateway"]["VpnGatewayId"]
    ctx.on_cleanup(lambda: _release_gateway(lambda: ec2.delete_vpn_gateway(VpnGatewayId=vgw_id),
                                            "InvalidVpnGatewayID.NotFound"))
    assert re.fullmatch(r"vgw-[0-9a-f]{17}", vgw_id), f"VpnGatewayId has an unexpected form: {vgw_id!r}"
    _until(
        lambda: ec2.describe_vpn_gateways(VpnGatewayIds=[vgw_id])["VpnGateways"][0]["State"],
        lambda s: s == "available",
        "virtual private gateway available",
    )

    made = ec2.create_vpn_connection(
        Type="ipsec.1", CustomerGatewayId=cgw_id, VpnGatewayId=vgw_id,
        TagSpecifications=_tagged("vpn-connection", label),
    )["VpnConnection"]
    vpn_id = made["VpnConnectionId"]
    ctx.on_cleanup(lambda vid=vpn_id: _delete_vpn(ec2, vid))
    assert re.fullmatch(r"vpn-[0-9a-f]{17}", vpn_id), f"VpnConnectionId has an unexpected form: {vpn_id!r}"

    # An independent read of the stored connection, polled until its options are populated.
    stored = _until(
        lambda: ec2.describe_vpn_connections(VpnConnectionIds=[vpn_id])["VpnConnections"][0],
        lambda c: "EnableAcceleration" in c.get("Options", {}),
        "connection options readable",
    )
    assert stored["Options"]["EnableAcceleration"] is False, (
        f"a connection created without the option reads back EnableAcceleration "
        f"{stored['Options']['EnableAcceleration']!r}, expected False"
    )
    assert (stored["CustomerGatewayId"], stored["VpnGatewayId"]) == (cgw_id, vgw_id), (
        "the stored connection names other gateways than the ones it was created with"
    )

    _delete_vpn(ec2, vpn_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
