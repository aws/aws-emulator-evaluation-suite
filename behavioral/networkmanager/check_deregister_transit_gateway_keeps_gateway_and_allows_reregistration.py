"""deregister-transit-gateway-keeps-gateway-and-allows-reregistration."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deregister-transit-gateway-keeps-gateway-and-allows-reregistration"
GROUP = "registration"
SERVICES = ["networkmanager"]

_NM_GONE = "ResourceNotFoundException"
_TGW_GONE = "InvalidTransitGatewayID.NotFound"
# A transit gateway takes minutes to become available and again to delete.
_TGW_WAIT_S = 900.0


def _span(ctx, floor: float, cap: float) -> float:
    """The seconds a wait may use: the runner's remaining time less a margin, within floor..cap."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 30.0))


def _wait(ctx, sample, met, goal: str, *, floor: float = 60.0, cap: float = 300.0):
    """Sample until ``met``; raise with the last sample once the span is used up."""
    span = _span(ctx, floor, cap)
    limit = time.monotonic() + span
    while True:
        last = sample()
        if met(last):
            return last
        if time.monotonic() > limit:
            raise AssertionError(f"{goal} not observed in {span:.0f}s; last sample {last!r}")
        time.sleep(2.0)


def _refusal(call):
    """``(code, message)`` of the refused call; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _tgw_state(ec2, tgw_id: str) -> str:
    gateways = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    assert len(gateways) == 1, f"DescribeTransitGateways by id returned {len(gateways)} gateways"
    return gateways[0]["State"]


def _registrations(nm, gn_id: str, tgw_arn: str) -> list:
    pages = nm.get_paginator("get_transit_gateway_registrations").paginate(
        GlobalNetworkId=gn_id, TransitGatewayArns=[tgw_arn]
    )
    return [r for page in pages for r in page["TransitGatewayRegistrations"]]


def _drop_gateway(ctx, ec2, tgw_id: str):
    """Teardown for the gateway: request deletion and wait for the deleted state."""

    def go() -> None:
        try:
            ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _TGW_GONE:
                raise
        _wait(ctx, lambda: _tgw_state(ec2, tgw_id), lambda s: s == "deleted",
              "transit gateway deleted", floor=120.0, cap=_TGW_WAIT_S)

    return go


def _drop_network(ctx, nm, gn_id: str):
    """Teardown for the global network: delete it and wait until it no longer lists."""

    def gone() -> bool:
        try:
            return nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"] == []
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _NM_GONE:
                return True
            raise

    def go() -> None:
        try:
            nm.delete_global_network(GlobalNetworkId=gn_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _NM_GONE:
                raise
        _wait(ctx, gone, bool, "global network deleted")

    return go


def _drop_registration(ctx, nm, gn_id: str, tgw_arn: str):
    """Teardown for the registration: deregister unless already gone, then wait until unlisted."""

    def go() -> None:
        if _registrations(nm, gn_id, tgw_arn):
            try:
                nm.deregister_transit_gateway(GlobalNetworkId=gn_id, TransitGatewayArn=tgw_arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != _NM_GONE:
                    raise
        _wait(ctx, lambda: _registrations(nm, gn_id, tgw_arn), lambda rs: rs == [], "registration removed")

    return go


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeregisterTransitGateway removes the registration but leaves the gateway itself available,
    a second deregistration is refused, and the same gateway registers to the network again.

    Reference: https://docs.aws.amazon.com/networkmanager/latest/APIReference/API_DeregisterTransitGateway.html
    Reference: https://docs.aws.amazon.com/network-manager/latest/tgwnm/deregister-tgw.html
    """
    nm = ctx.client("networkmanager")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-nm-tgw-")
    labels = [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]

    gateway = ec2.create_transit_gateway(
        Description=name,
        TagSpecifications=[{"ResourceType": "transit-gateway", "Tags": labels}],
    )["TransitGateway"]
    tgw_id = gateway["TransitGatewayId"]
    ctx.on_cleanup(_drop_gateway(ctx, ec2, tgw_id))
    tgw_arn = gateway["TransitGatewayArn"]
    assert re.fullmatch(r"tgw-[0-9a-f]{17}", tgw_id), f"TransitGatewayId reads {tgw_id!r}"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:ec2:{ctx.region}:{ctx.account}:transit-gateway/{tgw_id}", tgw_arn
    ), f"TransitGatewayArn reads {tgw_arn!r}"

    gn_id = nm.create_global_network(Description=name, Tags=labels[:1])["GlobalNetwork"]["GlobalNetworkId"]
    ctx.on_cleanup(_drop_network(ctx, nm, gn_id))
    assert re.fullmatch(r"global-network-[0-9a-f]+", gn_id), f"GlobalNetworkId reads {gn_id!r}"
    _wait(
        ctx,
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"][0]["State"],
        lambda s: s == "AVAILABLE",
        "global network AVAILABLE",
    )
    _wait(ctx, lambda: _tgw_state(ec2, tgw_id), lambda s: s == "available",
          "transit gateway available", floor=120.0, cap=_TGW_WAIT_S)

    nm.register_transit_gateway(GlobalNetworkId=gn_id, TransitGatewayArn=tgw_arn)
    ctx.on_cleanup(_drop_registration(ctx, nm, gn_id, tgw_arn))
    live = _wait(
        ctx,
        lambda: _registrations(nm, gn_id, tgw_arn),
        lambda rs: len(rs) == 1 and rs[0]["State"]["Code"] == "AVAILABLE",
        "registration AVAILABLE",
    )
    assert live[0]["GlobalNetworkId"] == gn_id, f"registration names network {live[0]['GlobalNetworkId']!r}"

    released = nm.deregister_transit_gateway(GlobalNetworkId=gn_id, TransitGatewayArn=tgw_arn)[
        "TransitGatewayRegistration"
    ]
    assert released["GlobalNetworkId"] == gn_id, f"deregistration names network {released['GlobalNetworkId']!r}"
    assert released["TransitGatewayArn"] == tgw_arn, "deregistration names a different transit gateway ARN"

    remaining = _wait(
        ctx, lambda: _registrations(nm, gn_id, tgw_arn), lambda rs: rs == [], "registration removed"
    )
    assert remaining == [], f"GetTransitGatewayRegistrations still lists {len(remaining)} registration(s)"
    assert _tgw_state(ec2, tgw_id) == "available", (
        f"the deregistered transit gateway reads {_tgw_state(ec2, tgw_id)!r}, expected available"
    )

    code, message = _refusal(
        lambda: nm.deregister_transit_gateway(GlobalNetworkId=gn_id, TransitGatewayArn=tgw_arn)
    )
    assert (code, message) == ("ResourceNotFoundException", "Resource not found."), (
        f"a second deregistration answered {(code, message)!r}"
    )

    nm.register_transit_gateway(GlobalNetworkId=gn_id, TransitGatewayArn=tgw_arn)
    again = _wait(
        ctx,
        lambda: _registrations(nm, gn_id, tgw_arn),
        lambda rs: len(rs) == 1 and rs[0]["State"]["Code"] == "AVAILABLE",
        "registration AVAILABLE again",
    )
    assert again[0]["TransitGatewayArn"] == tgw_arn, "re-registration lists a different transit gateway ARN"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
