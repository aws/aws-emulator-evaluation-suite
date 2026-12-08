"""register-transit-gateway-in-second-global-network-rejected-until-deregistered."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-transit-gateway-in-second-global-network-rejected-until-deregistered"
GROUP = "transit-gateway-registration"
SERVICES = ["networkmanager"]

# A new transit gateway takes a few minutes to become available, and as long to delete.
_TGW_WAIT_S = 600.0
_REG_WAIT_S = 300.0
_GN_ID = re.compile(r"global-network-[0-9a-f]{17}")


def _budget(ctx, want_s: float) -> float:
    """``want_s`` capped by what the runner has left, with a floor so a wait always reads once."""
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(20.0, min(want_s, left - 30.0))


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming ``what`` and the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    interval = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(interval)
        interval = min(interval * 1.5, 10.0)


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _registrations(nm, gn_id: str, tgw_arn: str) -> list:
    """Every registration of ``tgw_arn`` the global network lists, across all pages."""
    found, token = [], None
    while True:
        kwargs = {"GlobalNetworkId": gn_id, "TransitGatewayArns": [tgw_arn]}
        if token:
            kwargs["NextToken"] = token
        page = nm.get_transit_gateway_registrations(**kwargs)
        found += [r for r in page.get("TransitGatewayRegistrations", [])
                  if r["TransitGatewayArn"] == tgw_arn]
        token = page.get("NextToken")
        if not token:
            return found


def _tgw_state(ec2, tgw_id: str) -> str:
    try:
        gws = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidTransitGatewayID.NotFound":
            return "deleted"
        raise
    return gws[0]["State"] if gws else "deleted"


def _delete_tgw(ctx, ec2, tgw_id: str) -> None:
    """Delete the gateway once it has left ``pending``, then wait until it reads deleted."""
    _poll(lambda: _tgw_state(ec2, tgw_id), lambda s: s != "pending",
          _budget(ctx, _TGW_WAIT_S), f"transit gateway {tgw_id} leaving pending")
    try:
        ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidTransitGatewayID.NotFound":
            raise
    _poll(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "deleted",
          _budget(ctx, _TGW_WAIT_S), f"transit gateway {tgw_id} deleted")


def _delete_gn(ctx, nm, gn_id: str) -> None:
    try:
        nm.delete_global_network(GlobalNetworkId=gn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"],
          lambda gns: gns == [], _budget(ctx, _REG_WAIT_S), f"global network {gn_id} gone")


def _deregister(ctx, nm, gn_id: str, tgw_arn: str) -> None:
    """Deregister if still listed, then wait until the global network no longer lists it."""
    if not _registrations(nm, gn_id, tgw_arn):
        return
    try:
        nm.deregister_transit_gateway(GlobalNetworkId=gn_id, TransitGatewayArn=tgw_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(lambda: _registrations(nm, gn_id, tgw_arn), lambda r: r == [],
          _budget(ctx, _REG_WAIT_S), f"registration in {gn_id} removed")


def _global_network(ctx, nm, label: str) -> str:
    gn = nm.create_global_network(
        Description=ctx.unique_name(f"sim2real-{label}-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["GlobalNetwork"]
    gn_id = gn["GlobalNetworkId"]
    ctx.on_cleanup(lambda g=gn_id: _delete_gn(ctx, nm, g))
    assert _GN_ID.fullmatch(gn_id), f"GlobalNetworkId {gn_id!r} is not global-network-<17 hex>"
    return gn_id


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A transit gateway registers in one global network only: a second global network refuses it
    until it is deregistered from the first, and then the same request succeeds.

    Reference: https://docs.aws.amazon.com/network-manager/latest/tgwnm/tgw-registrations.html
    Reference: https://docs.aws.amazon.com/network-manager/latest/tgwnm/deregister-tgw.html
    """
    nm = ctx.client("networkmanager")
    ec2 = ctx.client("ec2")

    tgw = ec2.create_transit_gateway(
        Description=ctx.unique_name("sim2real-tgw-"),
        TagSpecifications=[{
            "ResourceType": "transit-gateway",
            "Tags": [{"Key": "sim2real", "Value": CHECK},
                     {"Key": "Name", "Value": ctx.unique_name("sim2real-tgw-")}],
        }],
    )["TransitGateway"]
    tgw_id, tgw_arn = tgw["TransitGatewayId"], tgw["TransitGatewayArn"]
    ctx.on_cleanup(lambda t=tgw_id: _delete_tgw(ctx, ec2, t))
    assert re.fullmatch(r"tgw-[0-9a-f]{17}", tgw_id), f"TransitGatewayId {tgw_id!r}"
    arn_shape = rf"arn:aws:ec2:{re.escape(ctx.region)}:\d{{12}}:transit-gateway/{tgw_id}"
    assert re.fullmatch(arn_shape, tgw_arn), f"TransitGatewayArn {tgw_arn.split(':')[:4]!r} off shape"

    first = _global_network(ctx, nm, "gn-a")
    second = _global_network(ctx, nm, "gn-b")
    _poll(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "available",
          _budget(ctx, _TGW_WAIT_S), f"transit gateway {tgw_id} available")

    reg = nm.register_transit_gateway(GlobalNetworkId=first, TransitGatewayArn=tgw_arn)
    ctx.on_cleanup(lambda: _deregister(ctx, nm, first, tgw_arn))
    reg = reg["TransitGatewayRegistration"]
    echoed = (reg["GlobalNetworkId"] == first, reg["TransitGatewayArn"] == tgw_arn)
    assert echoed == (True, True), f"RegisterTransitGateway echo (network, arn) matched {echoed!r}"
    assert reg["State"]["Code"] != "FAILED", f"registration answered {reg['State']!r}"

    listed = _poll(lambda: _registrations(nm, first, tgw_arn),
                   lambda r: [x["State"]["Code"] for x in r] == ["AVAILABLE"],
                   _budget(ctx, _REG_WAIT_S), "registration AVAILABLE in the first network")
    assert listed[0]["GlobalNetworkId"] == first, f"listed under {listed[0]['GlobalNetworkId']!r}"

    # Registered first: a target that wrongly accepts the request still has it undone.
    ctx.on_cleanup(lambda: _deregister(ctx, nm, second, tgw_arn))
    code, message = _refusal(
        lambda: nm.register_transit_gateway(GlobalNetworkId=second, TransitGatewayArn=tgw_arn))
    assert code == "ValidationException", f"second registration refused with {code!r}"
    # The wording around the gateway is graded exactly; the gateway reference is masked.
    message = message or ""
    assert message.startswith("Transit gateway ") and message.endswith(
        " has already been registered or is in the process of being registered/deregistered."
    ), f"refusal message off template: {message.replace(tgw_arn, '<transit-gateway-arn>')!r}"
    assert tgw_id in message, "refusal message does not name the refused transit gateway"
    assert _registrations(nm, second, tgw_arn) == [], "the refused network lists the gateway"
    still = [r["State"]["Code"] for r in _registrations(nm, first, tgw_arn)]
    assert still == ["AVAILABLE"], f"first network's registration after the refusal: {still!r}"

    gone = nm.deregister_transit_gateway(GlobalNetworkId=first, TransitGatewayArn=tgw_arn)
    gone = gone["TransitGatewayRegistration"]
    assert (gone["GlobalNetworkId"], gone["TransitGatewayArn"]) == (first, tgw_arn), (
        "DeregisterTransitGateway did not echo the pair it removed")
    _poll(lambda: _registrations(nm, first, tgw_arn), lambda r: r == [],
          _budget(ctx, _REG_WAIT_S), "registration removed from the first network")

    moved = nm.register_transit_gateway(GlobalNetworkId=second, TransitGatewayArn=tgw_arn)
    moved = moved["TransitGatewayRegistration"]
    assert (moved["GlobalNetworkId"], moved["TransitGatewayArn"]) == (second, tgw_arn), (
        "RegisterTransitGateway into the second network did not echo its pair")
    _poll(lambda: _registrations(nm, second, tgw_arn),
          lambda r: [x["State"]["Code"] for x in r] == ["AVAILABLE"],
          _budget(ctx, _REG_WAIT_S), "registration AVAILABLE in the second network")
    assert _registrations(nm, first, tgw_arn) == [], "the first network lists the gateway again"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
