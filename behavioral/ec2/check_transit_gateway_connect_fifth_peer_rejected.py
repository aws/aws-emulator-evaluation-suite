"""transit-gateway-connect-fifth-peer-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-connect-fifth-peer-rejected"
GROUP = "limits"
SERVICES = ["ec2"]

_PEER_LIMIT = 4
_VPC_CIDR = "10.187.0.0/16"
_SUBNET_CIDR = "10.187.4.0/24"
_TGW_CIDR = "10.188.0.0/24"
# Five /29 blocks outside the ranges a Connect peer may not use.
_INSIDE = [f"169.254.120.{8 * i}/29" for i in range(_PEER_LIMIT + 1)]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; back off from 2 s and raise when the budget ends."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f} s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 300.0))


def _tags(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _tgw_state(ec2, tgw_id: str) -> str:
    return ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"][0]["State"]


def _attachment_state(ec2, attachment_id: str) -> str:
    found = ec2.describe_transit_gateway_attachments(
        TransitGatewayAttachmentIds=[attachment_id])["TransitGatewayAttachments"]
    return found[0]["State"] if found else "deleted"


def _peer_state(ec2, peer_id: str) -> str:
    found = ec2.describe_transit_gateway_connect_peers(
        TransitGatewayConnectPeerIds=[peer_id])["TransitGatewayConnectPeers"]
    return found[0]["State"] if found else "deleted"


def _start_peer_delete(ec2, peer_id: str, budget_s: float) -> None:
    """Issue the peer's delete once it has left ``pending``; waiting for it is the attachment's job."""
    _until(lambda: _peer_state(ec2, peer_id), lambda s: s != "pending", f"peer {peer_id} settled", budget_s)
    if _peer_state(ec2, peer_id) not in ("deleting", "deleted"):
        ec2.delete_transit_gateway_connect_peer(TransitGatewayConnectPeerId=peer_id)


def _live_peers(ec2, connect_id: str) -> dict[str, str]:
    """Peer id -> state for every peer on the attachment that is not yet deleted."""
    found = {}
    for page in ec2.get_paginator("describe_transit_gateway_connect_peers").paginate(
            Filters=[{"Name": "transit-gateway-attachment-id", "Values": [connect_id]}]):
        for p in page["TransitGatewayConnectPeers"]:
            if p["State"] != "deleted":
                found[p["TransitGatewayConnectPeerId"]] = p["State"]
    return found


def _delete_attachment(ec2, attachment_id: str, delete) -> None:
    _until(lambda: _attachment_state(ec2, attachment_id), lambda s: s not in ("pending", "modifying"),
           f"attachment {attachment_id} settled", 400.0)
    if _attachment_state(ec2, attachment_id) not in ("deleting", "deleted"):
        delete()
    _until(lambda: _attachment_state(ec2, attachment_id), lambda s: s == "deleted",
           f"attachment {attachment_id} deleted", 400.0)


def _delete_connect(ec2, connect_id: str) -> None:
    """Wait until no peer is left on the Connect attachment, then delete it."""
    _until(lambda: _live_peers(ec2, connect_id), lambda live: not live, f"peers of {connect_id} deleted", 500.0)
    _delete_attachment(ec2, connect_id,
                       lambda: ec2.delete_transit_gateway_connect(TransitGatewayAttachmentId=connect_id))


def _delete_tgw(ec2, tgw_id: str) -> None:
    _until(lambda: _tgw_state(ec2, tgw_id), lambda s: s != "pending", f"{tgw_id} settled", 400.0)
    if _tgw_state(ec2, tgw_id) not in ("deleting", "deleted"):
        ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    _until(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "deleted", f"{tgw_id} deleted", 400.0)


def _create_peer(ec2, connect_id: str, inside: str, peer_ip: str, name: str) -> dict:
    return ec2.create_transit_gateway_connect_peer(
        TransitGatewayAttachmentId=connect_id, PeerAddress=peer_ip, InsideCidrBlocks=[inside],
        TagSpecifications=_tags("transit-gateway-connect-peer", name))["TransitGatewayConnectPeer"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Connect attachment holds at most four Connect peers: a fifth is refused and creates nothing,
    and once one of the four is deleted the same fifth peer is accepted.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/transit-gateway-quotas.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-tgwpeers-")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reports no available zone"

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
                                  TagSpecifications=_tags("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    tgw_id = ec2.create_transit_gateway(
        Description=f"{name} connect peers", Options={"TransitGatewayCidrBlocks": [_TGW_CIDR]},
        TagSpecifications=_tags("transit-gateway", name))["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(_teardown(lambda: _delete_tgw(ec2, tgw_id), "InvalidTransitGatewayID.NotFound"))
    _until(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "available", "transit gateway available",
           _budget(ctx, 600.0))

    vpc_att = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw_id, VpcId=vpc_id, SubnetIds=[subnet_id],
        TagSpecifications=_tags("transit-gateway-attachment", name),
    )["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]
    ctx.on_cleanup(_teardown(lambda: _delete_attachment(
        ec2, vpc_att, lambda: ec2.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=vpc_att)),
        "InvalidTransitGatewayAttachmentID.NotFound"))
    _until(lambda: _attachment_state(ec2, vpc_att), lambda s: s == "available", "VPC attachment available",
           _budget(ctx, 600.0))

    connect_id = ec2.create_transit_gateway_connect(
        TransportTransitGatewayAttachmentId=vpc_att, Options={"Protocol": "gre"},
        TagSpecifications=_tags("transit-gateway-attachment", name),
    )["TransitGatewayConnect"]["TransitGatewayAttachmentId"]
    ctx.on_cleanup(_teardown(lambda: _delete_connect(ec2, connect_id), "InvalidTransitGatewayAttachmentID.NotFound"))
    _until(lambda: _attachment_state(ec2, connect_id), lambda s: s == "available",
           "Connect attachment available", _budget(ctx, 600.0))

    peers = []
    for i in range(_PEER_LIMIT):
        peer = _create_peer(ec2, connect_id, _INSIDE[i], f"10.187.4.{10 + i}", name)
        peer_id = peer["TransitGatewayConnectPeerId"]
        ctx.on_cleanup(_teardown(lambda p=peer_id: _start_peer_delete(ec2, p, 300.0),
                                 "InvalidTransitGatewayConnectPeerID.NotFound"))
        peers.append(peer_id)

    fifth_ip = f"10.187.4.{10 + _PEER_LIMIT}"
    refused = _refusal(lambda: _create_peer(ec2, connect_id, _INSIDE[_PEER_LIMIT], fifth_ip, name))
    assert refused == (
        "TransitGatewayConnectPeerLimitExceeded",
        f"Transit Gateway Connect Attachment {connect_id} has exceeded its Connect Peer limit.",
    ), f"fifth peer refusal {refused!r}"

    states = _until(lambda: _live_peers(ec2, connect_id),
                    lambda f: set(f) == set(peers) and all(v == "available" for v in f.values()),
                    "the four accepted peers available", _budget(ctx, 900.0))
    assert set(states) == set(peers), f"the attachment lists {sorted(states)!r} after the refusal"

    _start_peer_delete(ec2, peers[-1], _budget(ctx, 300.0))
    _until(lambda: _peer_state(ec2, peers[-1]), lambda v: v == "deleted", "one peer deleted", _budget(ctx, 600.0))
    replacement = _create_peer(ec2, connect_id, _INSIDE[_PEER_LIMIT], fifth_ip, name)
    replacement_id = replacement["TransitGatewayConnectPeerId"]
    ctx.on_cleanup(_teardown(lambda: _start_peer_delete(ec2, replacement_id, 300.0),
                             "InvalidTransitGatewayConnectPeerID.NotFound"))
    insides = replacement["ConnectPeerConfiguration"]["InsideCidrBlocks"]
    assert insides == [_INSIDE[_PEER_LIMIT]], f"the accepted fifth-block peer reads inside CIDRs {insides!r}"
    live = _until(lambda: _live_peers(ec2, connect_id), lambda f: replacement_id in f,
                  "replacement peer listed", _budget(ctx, 120.0))
    assert set(live) == set(peers[:-1]) | {replacement_id}, (
        f"after replacing one peer the attachment lists {sorted(live)!r}")

    # Retire the chain here, every peer at once, so teardown only has to confirm it is gone.
    for peer_id in [*peers[:-1], replacement_id]:
        _start_peer_delete(ec2, peer_id, _budget(ctx, 300.0))
    _delete_connect(ec2, connect_id)
    _delete_attachment(ec2, vpc_att,
                       lambda: ec2.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=vpc_att))
    _delete_tgw(ec2, tgw_id)
    assert _tgw_state(ec2, tgw_id) == "deleted", "the transit gateway did not reach deleted"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
