"""vpn-connection-reserved-tunnel-inside-cidr-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpn-connection-reserved-tunnel-inside-cidr-rejected"
GROUP = "site-to-site-vpn"
SERVICES = ["ec2"]

_RESERVED = "169.254.169.252/30"
_NEIGHBOUR = "169.254.169.248/30"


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


def _refusal(call) -> tuple:
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _await(read, done, *, what: str, budget_s: float):
    """Read until ``done(value)`` holds; raise naming ``what`` otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s")
        time.sleep(2)


def _live_connections(ec2, cgw_id: str) -> list:
    found = ec2.describe_vpn_connections(
        Filters=[{"Name": "customer-gateway-id", "Values": [cgw_id]}])["VpnConnections"]
    return [c for c in found if c["State"] not in ("deleting", "deleted")]


def _delete_vpn(ec2, vpn_id: str) -> None:
    try:
        ec2.delete_vpn_connection(VpnConnectionId=vpn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpnConnectionID.NotFound":
            raise
        return
    # The gateways are deleted after this, and refuse while the connection is still deleting.
    _await(lambda: ec2.describe_vpn_connections(VpnConnectionIds=[vpn_id])["VpnConnections"][0]["State"],
           lambda s: s == "deleted", what="the VPN connection reaching deleted", budget_s=900)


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A tunnel inside CIDR on the reserved list is refused and creates no connection, while the
    adjacent unreserved /30 in the same request shape is accepted and reported as chosen.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_VpnTunnelOptionsSpecification.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-vpnrsv-")

    cgw_id = ec2.create_customer_gateway(
        Type="ipsec.1", BgpAsn=65020, PublicIp="203.0.113.45",
        TagSpecifications=_tagged("customer-gateway", name))["CustomerGateway"]["CustomerGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_customer_gateway(CustomerGatewayId=cgw_id),
                             "InvalidCustomerGatewayID.NotFound"))
    vgw_id = ec2.create_vpn_gateway(
        Type="ipsec.1", TagSpecifications=_tagged("vpn-gateway", name))["VpnGateway"]["VpnGatewayId"]
    ctx.on_cleanup(lambda: _delete_vgw(ec2, vgw_id))
    _await(lambda: ec2.describe_vpn_gateways(VpnGatewayIds=[vgw_id])["VpnGateways"][0]["State"],
           lambda s: s == "available", what="the virtual private gateway available", budget_s=300)

    def create(cidr: str) -> dict:
        return ec2.create_vpn_connection(
            Type="ipsec.1", CustomerGatewayId=cgw_id, VpnGatewayId=vgw_id,
            Options={"StaticRoutesOnly": True, "TunnelOptions": [{"TunnelInsideCidr": cidr}, {}]},
            TagSpecifications=_tagged("vpn-connection", name))

    got = _refusal(lambda: create(_RESERVED))
    expected = ("InvalidParameterValue",
                f"Value ({_RESERVED}) for parameter TunnelInsideCidr is invalid.")
    assert got == expected, f"a reserved inside CIDR answered {got!r}, expected {expected!r}"
    stray = _live_connections(ec2, cgw_id)
    assert stray == [], f"the refused request left {len(stray)} connection(s) on the customer gateway"

    vpn = create(_NEIGHBOUR)["VpnConnection"]
    vpn_id = vpn["VpnConnectionId"]
    ctx.on_cleanup(lambda: _delete_vpn(ec2, vpn_id))
    cidrs = [o.get("TunnelInsideCidr") for o in vpn["Options"]["TunnelOptions"]]
    assert _NEIGHBOUR in cidrs and _RESERVED not in cidrs, (
        f"the accepted connection reports inside CIDRs {cidrs!r}; expected {_NEIGHBOUR} and not {_RESERVED}"
    )
    listed = _await(lambda: _live_connections(ec2, cgw_id), lambda c: len(c) == 1,
                    what="exactly the accepted connection listed on the customer gateway", budget_s=120)
    assert listed[0]["VpnConnectionId"] == vpn_id, "the listed connection is not the accepted one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
