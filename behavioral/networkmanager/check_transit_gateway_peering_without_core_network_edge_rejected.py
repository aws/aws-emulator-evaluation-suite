"""transit-gateway-peering-without-core-network-edge-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-peering-without-core-network-edge-rejected"
GROUP = "state-machine"
SERVICES = ["networkmanager"]

# A transit gateway takes minutes to become available and minutes more to finish deleting.
_TGW_READY_BUDGET_S = 480
_TGW_GONE_BUDGET_S = 480
_NM_BUDGET_S = 180

_TGW_ID = re.compile(r"^tgw-[0-9a-f]{8,17}$")
_GN_ID = re.compile(r"^global-network-[0-9a-f]{8,17}$")
_CN_ID = re.compile(r"^core-network-[0-9a-f]{8,17}$")


def _poll(ctx, read, done, budget_s, what):
    """Re-read, backing off from 2 s, until ``done(value)``; raise naming the last value when the time is spent."""
    deadline = time.monotonic() + max(10.0, min(budget_s, ctx.time_left() - 30.0))
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in time; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _refusal(fn):
    """``(code, message, response)`` of the refused call; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message"), exc.response
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _missing(fn, code):
    """True once ``fn`` is refused with ``code``; any other error raises."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return True
        raise
    return False


def _tgw_state(ec2, tgw_id):
    gws = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    assert len(gws) == 1, f"DescribeTransitGateways returned {len(gws)} gateways for one id"
    return gws[0]["State"]


def _delete_tgw(ctx, ec2, tgw_id):
    """Delete the transit gateway once it has left pending, then wait until it reads deleted."""
    state = _poll(ctx, lambda: _tgw_state(ec2, tgw_id), lambda s: s != "pending",
                  _TGW_READY_BUDGET_S, "transit gateway out of pending")
    if state not in ("deleting", "deleted"):
        try:
            ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidTransitGatewayID.NotFound":
                raise
    _poll(ctx, lambda: _tgw_state(ec2, tgw_id), lambda s: s == "deleted",
          _TGW_GONE_BUDGET_S, "transit gateway deleted")


def _registrations(nm, gn_id, tgw_arn):
    pages = nm.get_paginator("get_transit_gateway_registrations").paginate(
        GlobalNetworkId=gn_id, TransitGatewayArns=[tgw_arn]
    )
    return [r for p in pages for r in p["TransitGatewayRegistrations"]]


def _deregister(ctx, nm, gn_id, tgw_arn):
    try:
        nm.deregister_transit_gateway(GlobalNetworkId=gn_id, TransitGatewayArn=tgw_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(ctx, lambda: [r["State"]["Code"] for r in _registrations(nm, gn_id, tgw_arn)],
          lambda codes: all(c == "DELETED" for c in codes), _NM_BUDGET_S, "registration removed")


def _delete_core_network(ctx, nm, cn_id):
    try:
        nm.delete_core_network(CoreNetworkId=cn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(ctx, lambda: _missing(lambda: nm.get_core_network(CoreNetworkId=cn_id),
                                "ResourceNotFoundException"),
          bool, _NM_BUDGET_S, "core network gone")


def _global_networks(nm, gn_id):
    try:
        return nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _delete_global_network(ctx, nm, gn_id):
    try:
        nm.delete_global_network(GlobalNetworkId=gn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(ctx, lambda: _global_networks(nm, gn_id), lambda gns: gns == [], _NM_BUDGET_S,
          "global network gone")


def _delete_peering(nm, peering_id):
    try:
        nm.delete_peering(PeeringId=peering_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A transit gateway peering on a core network with no edge in its Region is refused,
    even though Network Manager accepts the same gateway into the global network.

    Reference: https://docs.aws.amazon.com/network-manager/latest/cloudwan/cloudwan-peerings-create.html
    """
    ec2 = ctx.client("ec2")
    nm = ctx.client("networkmanager")
    label = ctx.unique_name("sim2real-behav-tgwpeer-")
    tag = [{"Key": "sim2real", "Value": label}]

    tgw = ec2.create_transit_gateway(
        Description=label,
        TagSpecifications=[{"ResourceType": "transit-gateway", "Tags": [*tag, {"Key": "Name", "Value": label}]}],
    )["TransitGateway"]
    tgw_id = tgw["TransitGatewayId"]
    ctx.on_cleanup(lambda t=tgw_id: _delete_tgw(ctx, ec2, t))
    assert _TGW_ID.match(tgw_id), f"transit gateway id {tgw_id!r} does not match tgw-<hex>"
    tgw_arn = tgw["TransitGatewayArn"]
    expected_arn = f"arn:aws:ec2:{ctx.region}:{ctx.account}:transit-gateway/{tgw_id}"
    assert tgw_arn == expected_arn, f"transit gateway ARN has the wrong form: {tgw_arn!r}"

    gn_id = nm.create_global_network(Description=label, Tags=tag)["GlobalNetwork"]["GlobalNetworkId"]
    ctx.on_cleanup(lambda g=gn_id: _delete_global_network(ctx, nm, g))
    assert _GN_ID.match(gn_id), f"global network id {gn_id!r} does not match global-network-<hex>"
    _poll(ctx, lambda: [g["State"] for g in _global_networks(nm, gn_id)],
          lambda s: s == ["AVAILABLE"], _NM_BUDGET_S, "global network AVAILABLE")

    cn_id = nm.create_core_network(GlobalNetworkId=gn_id, Description=label, Tags=tag,
                                   ClientToken=str(uuid.uuid4()))["CoreNetwork"]["CoreNetworkId"]
    ctx.on_cleanup(lambda c=cn_id: _delete_core_network(ctx, nm, c))
    assert _CN_ID.match(cn_id), f"core network id {cn_id!r} does not match core-network-<hex>"
    core = _poll(ctx, lambda: nm.get_core_network(CoreNetworkId=cn_id)["CoreNetwork"],
                 lambda c: c["State"] == "AVAILABLE", _NM_BUDGET_S, "core network AVAILABLE")
    # No policy was ever executed, so the core network has no edge anywhere.
    assert core.get("Edges", []) == [], f"a core network with no live policy reports edges {core['Edges']!r}"

    _poll(ctx, lambda: _tgw_state(ec2, tgw_id), lambda s: s == "available",
          _TGW_READY_BUDGET_S, "transit gateway available")

    # Positive control: the same gateway ARN is accepted into the core network's global network.
    reg = nm.register_transit_gateway(GlobalNetworkId=gn_id, TransitGatewayArn=tgw_arn)
    ctx.on_cleanup(lambda g=gn_id, a=tgw_arn: _deregister(ctx, nm, g, a))
    assert reg["TransitGatewayRegistration"]["TransitGatewayArn"] == tgw_arn, (
        f"registration names another gateway: {reg['TransitGatewayRegistration']!r}"
    )
    registered = _poll(ctx, lambda: _registrations(nm, gn_id, tgw_arn),
                       lambda rs: [r["State"]["Code"] for r in rs] == ["AVAILABLE"],
                       _NM_BUDGET_S, "registration AVAILABLE")
    assert registered[0]["GlobalNetworkId"] == gn_id, f"registration is in another network: {registered!r}"

    def _peer():
        out = nm.create_transit_gateway_peering(
            CoreNetworkId=cn_id, TransitGatewayArn=tgw_arn, Tags=tag, ClientToken=str(uuid.uuid4())
        )
        pid = out["TransitGatewayPeering"]["Peering"]["PeeringId"]
        ctx.on_cleanup(lambda p=pid: _delete_peering(nm, p))
        return out

    code, message, response = _refusal(_peer)
    assert (code, message) == (
        "ValidationException", f"Core Network edge location ({ctx.region}) not available."
    ), f"peering without an edge answered {code!r}: {message!r}"
    assert response.get("Reason") == "Other", f"refusal reason was {response.get('Reason')!r}, expected 'Other'"

    # Effect absent: the core network lists no peering, and the gateway is still registered.
    pages = nm.get_paginator("list_peerings").paginate(CoreNetworkId=cn_id)
    peerings = [p for page in pages for p in page["Peerings"]]
    assert peerings == [], f"the refused request left peerings on the core network: {peerings!r}"
    still = [r["State"]["Code"] for r in _registrations(nm, gn_id, tgw_arn)]
    assert still == ["AVAILABLE"], f"the refused peering changed the gateway registration: {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
