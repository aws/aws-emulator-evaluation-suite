"""vpn-connection-with-conflicting-routing-option-between-same-gateways-rejected."""
from __future__ import annotations

import hashlib
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "vpn-connection-with-conflicting-routing-option-between-same-gateways-rejected"
GROUP = "routing"
SERVICES = ["ec2"]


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


def _retry_in_use(delete) -> None:
    """Gateways answer IncorrectState for a while after their connection is deleted."""
    for attempt in range(8):
        try:
            delete()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "IncorrectState" or attempt == 7:
                raise
        time.sleep(min(30, 2 ** (attempt + 1)))


def _remove_connection(ec2, vpn_id: str) -> None:
    ec2.delete_vpn_connection(VpnConnectionId=vpn_id)
    deadline = time.monotonic() + 600
    while True:
        seen = ec2.describe_vpn_connections(VpnConnectionIds=[vpn_id])["VpnConnections"]
        if not seen or seen[0]["State"] == "deleted":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"connection still {seen[0]['State']!r} 600 s after its delete")
        time.sleep(2)


def _live_connections(ec2, cgw_id: str) -> list[str]:
    """Connections on ``cgw_id`` that are not deleting or deleted."""
    found = ec2.describe_vpn_connections(
        Filters=[
            {"Name": "customer-gateway-id", "Values": [cgw_id]},
            {"Name": "state", "Values": ["pending", "available"]},
        ]
    )["VpnConnections"]
    return sorted(c["VpnConnectionId"] for c in found)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A repeated CreateVpnConnection between the same two gateways returns the same connection, and
    static-routes-only there is refused as a conflict with its default (false), creating nothing,
    while another customer gateway gets a static-routes-only connection to that gateway.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateVpnConnection.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-vpnopt-")
    marker = [{"Key": "sim2real", "Value": name}]
    # The same address and ASN return an existing customer gateway; keep both unique to the run.
    digest = int(hashlib.sha256(name.encode()).hexdigest(), 16)

    vgw_id = ec2.create_vpn_gateway(
        Type="ipsec.1", TagSpecifications=[{"ResourceType": "vpn-gateway", "Tags": marker}]
    )["VpnGateway"]["VpnGatewayId"]
    assert re.fullmatch(r"vgw-[0-9a-f]+", vgw_id), f"CreateVpnGateway returned the id {vgw_id!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: _retry_in_use(lambda: ec2.delete_vpn_gateway(VpnGatewayId=vgw_id)),
            "InvalidVpnGatewayID.NotFound",
        )
    )
    deadline = time.monotonic() + 120
    while True:
        gateways = ec2.describe_vpn_gateways(
            Filters=[{"Name": "vpn-gateway-id", "Values": [vgw_id]}]
        )["VpnGateways"]
        if gateways and gateways[0]["State"] == "available":
            break
        assert time.monotonic() < deadline, f"gateway never became available: {gateways!r}"
        time.sleep(2)

    def customer_gateway(offset: int) -> str:
        made = ec2.create_customer_gateway(
            BgpAsn=65000 - digest % 400 + offset,
            PublicIp=f"198.51.100.{1 + digest % 250 + offset}",
            Type="ipsec.1",
            TagSpecifications=[{"ResourceType": "customer-gateway", "Tags": marker}],
        )["CustomerGateway"]["CustomerGatewayId"]
        assert re.fullmatch(r"cgw-[0-9a-f]+", made), f"CreateCustomerGateway returned {made!r}"
        ctx.on_cleanup(
            _teardown(
                lambda: _retry_in_use(lambda: ec2.delete_customer_gateway(CustomerGatewayId=made)),
                "InvalidCustomerGatewayID.NotFound",
            )
        )
        return made

    cgw_id = customer_gateway(0)

    def create(gateway: str = cgw_id, **options) -> str:
        vpn_id = ec2.create_vpn_connection(
            Type="ipsec.1",
            CustomerGatewayId=gateway,
            VpnGatewayId=vgw_id,
            TagSpecifications=[{"ResourceType": "vpn-connection", "Tags": marker}],
            **options,
        )["VpnConnection"]["VpnConnectionId"]
        assert re.fullmatch(r"vpn-[0-9a-f]+", vpn_id), f"CreateVpnConnection returned {vpn_id!r}"
        ctx.on_cleanup(
            _teardown(lambda: _remove_connection(ec2, vpn_id), "InvalidVpnConnectionID.NotFound")
        )
        return vpn_id

    first_id = create()
    repeat_id = create()
    assert repeat_id == first_id, "an identical CreateVpnConnection made a second connection"

    try:
        conflicting_id = create(Options={"StaticRoutesOnly": True})
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        raise AssertionError(
            "a static-routes-only connection over the same gateways was accepted; "
            f"same id as the first: {conflicting_id == first_id}"
        )
    assert code == "InvalidOption.Conflict", f"the conflicting connection was refused with {code!r}"
    assert message == (
        "There already exists a VpnConnection with different option value "
        "(static-routes-only=false) between customer gateway and VPN gateway. "
        f"cgw-id: {cgw_id}, vgw-id: {vgw_id}, vpn-id: {first_id}"
    ), f"the conflicting connection was refused with the message {message!r}"

    live = _live_connections(ec2, cgw_id)
    assert live == [first_id], f"expected only the first connection on the gateway, got {live!r}"
    options = ec2.describe_vpn_connections(VpnConnectionIds=[first_id])["VpnConnections"][0][
        "Options"
    ]
    assert options["StaticRoutesOnly"] is False, f"the first connection now reads {options!r}"

    # Without a conflict, static-routes-only is accepted on the same virtual private gateway.
    twin_cgw = customer_gateway(1)
    assert twin_cgw != cgw_id, "a second address and ASN returned the first customer gateway"
    twin_id = create(twin_cgw, Options={"StaticRoutesOnly": True})
    assert twin_id != first_id, "the static-routes-only twin returned the first connection"
    twin = ec2.describe_vpn_connections(VpnConnectionIds=[twin_id])["VpnConnections"][0]
    assert twin["Options"]["StaticRoutesOnly"] is True, f"the twin reads {twin['Options']!r}"
    assert twin["VpnGatewayId"] == vgw_id, f"the twin is on {twin['VpnGatewayId']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
