"""vpn-connection-default-bgp-routing-refuses-a-static-route-rejected."""
from __future__ import annotations

import hashlib
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "vpn-connection-default-bgp-routing-refuses-a-static-route-rejected"
GROUP = "routing"
SERVICES = ["ec2"]

_DESTINATION = "172.21.0.0/16"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_while_in_use(delete) -> None:
    """A gateway stays in use for a while after its VPN connection reads deleted: back off."""
    for attempt in range(8):
        try:
            delete()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "IncorrectState" or attempt == 7:
                raise
        time.sleep(min(30, 2 ** (attempt + 1)))


def _delete_vpn(ec2, vpn_id: str) -> None:
    """Delete the connection and wait until it reads deleted, so its gateways can go."""
    ec2.delete_vpn_connection(VpnConnectionId=vpn_id)
    deadline = time.monotonic() + 600
    while True:
        found = ec2.describe_vpn_connections(VpnConnectionIds=[vpn_id])["VpnConnections"]
        if not found or found[0]["State"] == "deleted":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"VPN connection still {found[0]['State']!r} after 600 s")
        time.sleep(2)


def _gateway_available(ec2, vgw_id: str) -> None:
    deadline = time.monotonic() + 120
    while True:
        found = ec2.describe_vpn_gateways(
            Filters=[{"Name": "vpn-gateway-id", "Values": [vgw_id]}]
        )["VpnGateways"]
        if found and found[0]["State"] == "available":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"virtual private gateway never became available: {found!r}")
        time.sleep(2)


def _routes(ec2, vpn_id: str) -> list[dict]:
    return ec2.describe_vpn_connections(VpnConnectionIds=[vpn_id])["VpnConnections"][0]["Routes"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A VPN connection created without StaticRoutesOnly uses BGP: it reads StaticRoutesOnly false
    and refuses a static route, which a static-routes-only connection on the same gateway accepts.

    Reference: https://docs.aws.amazon.com/vpn/latest/s2svpn/VPNRoutingTypes.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_VpnConnectionOptionsSpecification.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-vpnbgp-")
    marker = [{"Key": "sim2real", "Value": name}]
    # A customer gateway with the same address and ASN is returned, not created: derive both
    # from the run's own name so no other run's gateway is reused.
    seed = int(hashlib.sha256(name.encode()).hexdigest(), 16)
    asn = 64512 + seed % 1000
    octet = 1 + seed % 250

    vgw_id = ec2.create_vpn_gateway(
        Type="ipsec.1", TagSpecifications=[{"ResourceType": "vpn-gateway", "Tags": marker}]
    )["VpnGateway"]["VpnGatewayId"]
    assert re.fullmatch(r"vgw-[0-9a-f]+", vgw_id), f"CreateVpnGateway returned the id {vgw_id!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: _delete_while_in_use(lambda: ec2.delete_vpn_gateway(VpnGatewayId=vgw_id)),
            "InvalidVpnGatewayID.NotFound",
        )
    )
    _gateway_available(ec2, vgw_id)

    def customer_gateway(offset: int) -> str:
        cgw_id = ec2.create_customer_gateway(
            BgpAsn=asn + offset,
            PublicIp=f"198.51.100.{octet + offset}",
            Type="ipsec.1",
            TagSpecifications=[{"ResourceType": "customer-gateway", "Tags": marker}],
        )["CustomerGateway"]["CustomerGatewayId"]
        assert re.fullmatch(r"cgw-[0-9a-f]+", cgw_id), f"CreateCustomerGateway returned {cgw_id!r}"
        ctx.on_cleanup(
            _teardown(
                lambda: _delete_while_in_use(
                    lambda: ec2.delete_customer_gateway(CustomerGatewayId=cgw_id)
                ),
                "InvalidCustomerGatewayID.NotFound",
            )
        )
        return cgw_id

    def connection(cgw_id: str, **options) -> str:
        vpn_id = ec2.create_vpn_connection(
            Type="ipsec.1",
            CustomerGatewayId=cgw_id,
            VpnGatewayId=vgw_id,
            TagSpecifications=[{"ResourceType": "vpn-connection", "Tags": marker}],
            **options,
        )["VpnConnection"]["VpnConnectionId"]
        assert re.fullmatch(r"vpn-[0-9a-f]+", vpn_id), f"CreateVpnConnection returned {vpn_id!r}"
        ctx.on_cleanup(
            _teardown(lambda: _delete_vpn(ec2, vpn_id), "InvalidVpnConnectionID.NotFound")
        )
        return vpn_id

    bgp_cgw, static_cgw = customer_gateway(0), customer_gateway(1)
    assert bgp_cgw != static_cgw, "a second address and ASN returned the first customer gateway"
    bgp_id = connection(bgp_cgw)
    static_id = connection(static_cgw, Options={"StaticRoutesOnly": True})
    assert bgp_id != static_id, f"both connections share the id {bgp_id!r}"

    described = ec2.describe_vpn_connections(VpnConnectionIds=[bgp_id])["VpnConnections"][0]
    assert described["Options"]["StaticRoutesOnly"] is False, (
        f"a connection created without the option reads {described['Options']!r}"
    )

    try:
        ec2.create_vpn_connection_route(VpnConnectionId=bgp_id, DestinationCidrBlock=_DESTINATION)
        got = None
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert got == (
        "InvalidVpnConnection.InvalidType",
        "Static routes can be used only with static-routes-only VPN connections",
    ), f"a static route on a BGP connection was answered with {got!r}"
    bgp_routes = _routes(ec2, bgp_id)
    assert bgp_routes == [], f"the refused route is listed on the BGP connection: {bgp_routes!r}"

    ec2.create_vpn_connection_route(VpnConnectionId=static_id, DestinationCidrBlock=_DESTINATION)
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_vpn_connection_route(
                VpnConnectionId=static_id, DestinationCidrBlock=_DESTINATION
            ),
            "InvalidRoute.NotFound",
        )
    )
    deadline = time.monotonic() + 120
    while True:
        listed = _routes(ec2, static_id)
        states = {r["DestinationCidrBlock"]: r.get("State") for r in listed}
        if states.get(_DESTINATION) == "available":
            break
        assert time.monotonic() < deadline, (
            f"the static connection's route never became available: {listed!r}"
        )
        time.sleep(2)
    assert set(states) == {_DESTINATION}, f"the static connection lists {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
