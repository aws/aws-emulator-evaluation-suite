"""delete-customer-gateway-in-use-by-vpn-connection-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-customer-gateway-in-use-by-vpn-connection-rejected"
GROUP = "site-to-site-vpn"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait_for(read, done, what: str, *, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(30.0, min(want, left - 120.0))


def _once_released(fn) -> None:
    """Run a gateway delete, waiting with backoff while a deleted connection still holds it."""
    delay = 2.0
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "IncorrectState" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _tagspec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


def _state(describe, key: str, **ident) -> str:
    """The State of one gateway or connection, or 'absent' when it no longer lists."""
    items = describe(**ident)[key]
    return items[0]["State"] if items else "absent"


def _delete_vpn(ec2, vpn_id: str, budget_s: float) -> None:
    """Delete the VPN connection and wait until it reads deleted, so its gateways can go."""
    ec2.delete_vpn_connection(VpnConnectionId=vpn_id)
    _wait_for(
        lambda: _state(ec2.describe_vpn_connections, "VpnConnections", VpnConnectionIds=[vpn_id]),
        lambda s: s in ("deleted", "absent"),
        "the VPN connection reaching deleted",
        budget_s=budget_s,
    )


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteCustomerGateway is refused with IncorrectState while a VPN connection uses the gateway,
    which stays available; once that connection reads deleted, the same delete succeeds.

    Reference: https://docs.aws.amazon.com/vpn/latest/s2svpn/delete-vpn.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-cgw-inuse-")

    cgw_id = ec2.create_customer_gateway(
        BgpAsn=65010,
        PublicIp="203.0.113.41",
        Type="ipsec.1",
        TagSpecifications=_tagspec("customer-gateway", name),
    )["CustomerGateway"]["CustomerGatewayId"]
    ctx.on_cleanup(
        _teardown(
            lambda: _once_released(lambda: ec2.delete_customer_gateway(CustomerGatewayId=cgw_id)),
            "InvalidCustomerGatewayID.NotFound",
        )
    )
    assert re.fullmatch(r"cgw-[0-9a-f]{8,17}", cgw_id), f"customer gateway id {cgw_id!r}"

    vgw_id = ec2.create_vpn_gateway(
        Type="ipsec.1", TagSpecifications=_tagspec("vpn-gateway", name)
    )["VpnGateway"]["VpnGatewayId"]
    ctx.on_cleanup(
        _teardown(
            lambda: _once_released(lambda: ec2.delete_vpn_gateway(VpnGatewayId=vgw_id)),
            "InvalidVpnGatewayID.NotFound",
        )
    )
    assert re.fullmatch(r"vgw-[0-9a-f]{8,17}", vgw_id), f"VPN gateway id {vgw_id!r}"
    _wait_for(
        lambda: _state(ec2.describe_vpn_gateways, "VpnGateways", VpnGatewayIds=[vgw_id]),
        lambda s: s == "available",
        "the VPN gateway reaching available",
        budget_s=120.0,
    )

    vpn_id = ec2.create_vpn_connection(
        CustomerGatewayId=cgw_id,
        VpnGatewayId=vgw_id,
        Type="ipsec.1",
        Options={"StaticRoutesOnly": True},
        TagSpecifications=_tagspec("vpn-connection", name),
    )["VpnConnection"]["VpnConnectionId"]
    ctx.on_cleanup(
        _teardown(
            lambda: _delete_vpn(ec2, vpn_id, _budget(ctx, 600.0)),
            "InvalidVpnConnectionID.NotFound",
        )
    )
    assert re.fullmatch(r"vpn-[0-9a-f]{8,17}", vpn_id), f"VPN connection id {vpn_id!r}"

    got = _refusal(lambda: ec2.delete_customer_gateway(CustomerGatewayId=cgw_id))
    assert got == (
        "IncorrectState",
        "The customer gateway is in use.",
    ), f"deleting a customer gateway a VPN connection uses gave {got!r}"
    held = _state(
        ec2.describe_customer_gateways, "CustomerGateways", CustomerGatewayIds=[cgw_id]
    )
    assert held == "available", f"after the refused delete the customer gateway reads {held!r}"

    _delete_vpn(ec2, vpn_id, _budget(ctx, 600.0))

    _once_released(lambda: ec2.delete_customer_gateway(CustomerGatewayId=cgw_id))
    _wait_for(
        lambda: _state(
            ec2.describe_customer_gateways, "CustomerGateways", CustomerGatewayIds=[cgw_id]
        ),
        lambda s: s in ("deleted", "absent"),
        "the customer gateway reaching deleted",
        budget_s=120.0,
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
