"""register-transit-gateway-by-bare-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-transit-gateway-by-bare-id-rejected"
GROUP = "transit-gateway-registration"
SERVICES = ["ec2", "networkmanager"]

_MARK = {"Key": "sim2real", "Value": CHECK}
_PROVISION_S = 600.0
_SETTLE_S = 300.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(20.0, min(want_s, left - 60.0))


def _until(read, ok, what: str, budget_s: float):
    """Read until ``ok(value)`` holds; raise with the last value once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _state(describe, key: str, gone: str) -> str:
    """The EC2 ``State`` of one resource, or ``deleted`` once EC2 no longer knows it."""
    try:
        items = describe()[key]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == gone:
            return "deleted"
        raise
    return items[0]["State"] if items else "deleted"


def _refused(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _registrations(nm, gn_id: str, arn: str) -> list:
    codes, token = [], None
    while True:
        kw = {"GlobalNetworkId": gn_id, "TransitGatewayArns": [arn]}
        if token:
            kw["NextToken"] = token
        page = nm.get_transit_gateway_registrations(**kw)
        codes += [r["State"]["Code"] for r in page.get("TransitGatewayRegistrations", [])
                  if r["TransitGatewayArn"] == arn]
        token = page.get("NextToken")
        if not token:
            return codes


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterTransitGateway takes the gateway's ARN: the bare id EC2 minted is refused with
    AccessDeniedException and registers nothing, while the gateway's ARN registers to AVAILABLE.

    Reference: https://docs.aws.amazon.com/networkmanager/latest/APIReference/API_RegisterTransitGateway.html
    """
    ec2 = ctx.client("ec2")
    nm = ctx.client("networkmanager")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    assert re.fullmatch(rf"arn:[a-z-]+:(iam|sts)::{ctx.account}:\S+", caller), "caller ARN off shape"

    gn_id = nm.create_global_network(
        Description=ctx.unique_name("sim2real-xsvc-gn-"), Tags=[_MARK],
    )["GlobalNetwork"]["GlobalNetworkId"]

    def drop_network(g=gn_id) -> None:
        _teardown(lambda: nm.delete_global_network(GlobalNetworkId=g),
                  "ResourceNotFoundException")()
        _until(lambda: nm.describe_global_networks(GlobalNetworkIds=[g])["GlobalNetworks"],
               lambda found: found == [], f"global network {g} deleted", _cap(ctx, _SETTLE_S))

    ctx.on_cleanup(drop_network)
    assert re.fullmatch(r"global-network-[0-9a-f]{17}", gn_id), f"GlobalNetworkId {gn_id!r}"

    tgw = ec2.create_transit_gateway(
        Description=ctx.unique_name("sim2real-xsvc-tgw-"),
        TagSpecifications=[{"ResourceType": "transit-gateway", "Tags": [_MARK]}],
    )["TransitGateway"]
    tgw_id, tgw_arn = tgw["TransitGatewayId"], tgw["TransitGatewayArn"]

    def tgw_state(t=tgw_id) -> str:
        return _state(lambda: ec2.describe_transit_gateways(TransitGatewayIds=[t]),
                      "TransitGateways", "InvalidTransitGatewayID.NotFound")

    def drop_tgw(t=tgw_id) -> None:
        _until(tgw_state, lambda s: s != "pending", f"gateway {t} settled", _cap(ctx, _PROVISION_S))
        _teardown(lambda: ec2.delete_transit_gateway(TransitGatewayId=t),
                  "InvalidTransitGatewayID.NotFound")()
        _until(tgw_state, lambda s: s == "deleted", f"gateway {t} deleted", _cap(ctx, _PROVISION_S))

    ctx.on_cleanup(drop_tgw)
    assert re.fullmatch(r"tgw-[0-9a-f]{17}", tgw_id), f"TransitGatewayId {tgw_id!r}"
    assert re.fullmatch(rf"arn:[a-z-]+:ec2:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"transit-gateway/{tgw_id}", tgw_arn), (
        "TransitGatewayArn does not name this account, Region and gateway id")
    _until(tgw_state, lambda s: s == "available", f"gateway {tgw_id} available",
           _cap(ctx, _PROVISION_S))

    def deregister() -> None:
        if not _registrations(nm, gn_id, tgw_arn):
            return
        _teardown(lambda: nm.deregister_transit_gateway(
            GlobalNetworkId=gn_id, TransitGatewayArn=tgw_arn), "ResourceNotFoundException")()
        _until(lambda: _registrations(nm, gn_id, tgw_arn), lambda c: c == [],
               "registration removed", _cap(ctx, _SETTLE_S))

    # Registered before the call, so a target that wrongly accepts the id still has it undone.
    ctx.on_cleanup(deregister)
    got = _refused(lambda: nm.register_transit_gateway(
        GlobalNetworkId=gn_id, TransitGatewayArn=tgw_id))
    want = (f"User: {caller} is not authorized to perform: networkmanager:RegisterTransitGateway"
            f" on resource: {tgw_id} with an explicit deny in a resource-based policy")
    assert got == ("AccessDeniedException", want), (
        f"registering by the bare gateway id answered {got!r}")
    assert _registrations(nm, gn_id, tgw_arn) == [], "the refused gateway is listed by its ARN"

    reg = nm.register_transit_gateway(GlobalNetworkId=gn_id, TransitGatewayArn=tgw_arn)
    reg = reg["TransitGatewayRegistration"]
    assert (reg["GlobalNetworkId"], reg["TransitGatewayArn"]) == (gn_id, tgw_arn), (
        "RegisterTransitGateway by ARN did not echo the network and ARN it was sent")
    codes = _until(lambda: _registrations(nm, gn_id, tgw_arn), lambda c: c == ["AVAILABLE"],
                   "registration by ARN AVAILABLE", _cap(ctx, _SETTLE_S))
    assert codes == ["AVAILABLE"], f"registration by ARN reads {codes!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
