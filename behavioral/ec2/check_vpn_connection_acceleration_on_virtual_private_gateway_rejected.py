"""vpn-connection-acceleration-on-virtual-private-gateway-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpn-connection-acceleration-on-virtual-private-gateway-rejected"
GROUP = "vpn-connection-options"
SERVICES = ["ec2"]


def _await(read, done, what, limit_s=420.0):
    """Poll ``read`` until ``done`` holds for its value; on timeout raise with the last value."""
    end = time.monotonic() + limit_s
    value = None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not observed within {limit_s:.0f} s; last read {value!r}")
        time.sleep(2)


def _free_gateway(delete, missing_code):
    """Delete a gateway; back off while a connection that just finished deleting still holds it."""
    wait = 2.0
    for attempt in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == missing_code:
                return
            if code != "IncorrectState" or attempt == 9:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 30.0)


def _connection_state(ec2, vpn_id):
    found = ec2.describe_vpn_connections(VpnConnectionIds=[vpn_id])["VpnConnections"]
    return found[0]["State"] if found else "deleted"


def _drop_connection(ec2, vpn_id):
    """Delete a VPN connection and wait for State deleted, which frees its gateways."""
    try:
        ec2.delete_vpn_connection(VpnConnectionId=vpn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpnConnectionID.NotFound":
            raise
    _await(lambda: _connection_state(ec2, vpn_id), lambda s: s == "deleted", "VPN connection deleted")


def _live_on(ec2, cgw_id):
    """Ids of the connections on this customer gateway that are not deleting or deleted."""
    rows = ec2.describe_vpn_connections(
        Filters=[{"Name": "customer-gateway-id", "Values": [cgw_id]}]
    )["VpnConnections"]
    return sorted(r["VpnConnectionId"] for r in rows if r["State"] in ("pending", "available"))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateVpnConnection refuses EnableAcceleration on a virtual private gateway, which cannot
    accelerate, creating nothing; the same request without the option is accepted.

    Reference: https://docs.aws.amazon.com/vpn/latest/s2svpn/accelerated-vpn.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-vpn-noaccel-")

    def marks(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]

    cgw_id = ec2.create_customer_gateway(
        Type="ipsec.1", BgpAsn=65020, PublicIp="203.0.113.58", TagSpecifications=marks("customer-gateway"),
    )["CustomerGateway"]["CustomerGatewayId"]
    ctx.on_cleanup(lambda: _free_gateway(lambda: ec2.delete_customer_gateway(CustomerGatewayId=cgw_id),
                                         "InvalidCustomerGatewayID.NotFound"))
    assert re.fullmatch(r"cgw-[0-9a-f]{17}", cgw_id), f"CustomerGatewayId has an unexpected form: {cgw_id!r}"

    vgw_id = ec2.create_vpn_gateway(Type="ipsec.1", TagSpecifications=marks("vpn-gateway"))["VpnGateway"]["VpnGatewayId"]
    ctx.on_cleanup(lambda: _free_gateway(lambda: ec2.delete_vpn_gateway(VpnGatewayId=vgw_id),
                                         "InvalidVpnGatewayID.NotFound"))
    assert re.fullmatch(r"vgw-[0-9a-f]{17}", vgw_id), f"VpnGatewayId has an unexpected form: {vgw_id!r}"
    _await(
        lambda: ec2.describe_vpn_gateways(VpnGatewayIds=[vgw_id])["VpnGateways"][0]["State"],
        lambda s: s == "available",
        "virtual private gateway available",
    )

    request = {
        "Type": "ipsec.1",
        "CustomerGatewayId": cgw_id,
        "VpnGatewayId": vgw_id,
        "TagSpecifications": marks("vpn-connection"),
    }
    try:
        accepted = ec2.create_vpn_connection(**request, Options={"EnableAcceleration": True})["VpnConnection"]
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda vid=accepted["VpnConnectionId"]: _drop_connection(ec2, vid))
        raise AssertionError(f"an accelerated connection on a virtual private gateway was accepted: {accepted!r}")
    assert refusal == (
        "InvalidParameterCombination",
        "Accelerated VPN is only available for VPN connections to a Transit Gateway",
    ), f"acceleration on a virtual private gateway was refused with {refusal!r}"

    leftover = _live_on(ec2, cgw_id)
    assert leftover == [], f"the refused request left connections on the customer gateway: {leftover!r}"

    # The identical request without acceleration is accepted on the same gateways.
    made = ec2.create_vpn_connection(**request)["VpnConnection"]
    vpn_id = made["VpnConnectionId"]
    ctx.on_cleanup(lambda vid=vpn_id: _drop_connection(ec2, vid))
    assert re.fullmatch(r"vpn-[0-9a-f]{17}", vpn_id), f"VpnConnectionId has an unexpected form: {vpn_id!r}"
    _await(lambda: _live_on(ec2, cgw_id), lambda ids: ids == [vpn_id], "the accepted connection listed")

    _drop_connection(ec2, vpn_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
