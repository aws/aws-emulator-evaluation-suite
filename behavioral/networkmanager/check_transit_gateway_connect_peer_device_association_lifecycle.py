"""transit-gateway-connect-peer-device-association-lifecycle."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-connect-peer-device-association-lifecycle"
GROUP = "connect-peer-associations"
SERVICES = ["networkmanager"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_NM_GONE = ("ResourceNotFoundException",)
# Each provisioning wait is bounded by this and by what is left of the check's own budget.
_PROVISION_BUDGET_S = 900.0
_TEARDOWN_WAIT_S = 420.0
_VPC_CIDR = "10.31.0.0/16"
_SUBNET_CIDR = "10.31.1.0/24"
_GATEWAY_CIDR = "10.131.0.0/24"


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


def _bounded(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(60.0, min(cap, left - 480.0))


def _settle(read, ok, what: str, budget_s: float):
    """Re-read until ``ok(value)``, backing off from 2 s; raise with the last value seen."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not settled after {budget_s:.0f} s: {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _state_of(describe, missing: str):
    """The EC2 State of the first item, or ``deleted`` when EC2 reports it missing."""
    try:
        items = describe()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == missing:
            return "deleted"
        raise
    return items[0]["State"] if items else "deleted"


def _spec(kind: str, ctx) -> list[dict]:
    name = ctx.unique_name("sim2real-behav-nmcp-")
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, *_LABEL]}]


def _ec2_resource(ctx, describe, delete, missing: str, what: str, guard: dict | None = None):
    """Register a cleanup that waits out pending, deletes, and waits until EC2 reads it deleted."""

    def drop() -> None:
        state = _settle(lambda: _state_of(describe, missing),
                        lambda s: s not in ("pending", "initiating"), f"{what} before delete",
                        _TEARDOWN_WAIT_S)
        if state != "deleted":
            _teardown(delete, missing)()
        _settle(lambda: _state_of(describe, missing), lambda s: s == "deleted",
                f"{what} delete", _TEARDOWN_WAIT_S)
        if guard is not None:
            guard.pop(what, None)

    if guard is not None:
        guard[what] = "not confirmed deleted"
    ctx.on_cleanup(drop)


def _peer_associations(nm, gn_id: str, **kw) -> list[dict]:
    found: list[dict] = []
    pages = nm.get_paginator("get_transit_gateway_connect_peer_associations").paginate(
        GlobalNetworkId=gn_id, **kw
    )
    for page in pages:
        found.extend(page["TransitGatewayConnectPeerAssociations"])
    return found


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Connect peer on a registered transit gateway associates with a device and its link,
    lists AVAILABLE with both ids, and after disassociation no longer lists for the global network.

    Reference: https://docs.aws.amazon.com/networkmanager/latest/APIReference/API_AssociateTransitGatewayConnectPeer.html
    Reference: https://docs.aws.amazon.com/networkmanager/latest/APIReference/API_GetTransitGatewayConnectPeerAssociations.html
    """
    ec2 = ctx.client("ec2")
    nm = ctx.client("networkmanager")
    in_vpc: dict = {}

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=_spec("vpc", ctx))["Vpc"][
        "VpcId"
    ]

    def drop_vpc(v=vpc_id) -> None:
        if in_vpc:
            raise AssertionError(f"VPC {v} left in place; still in it: {in_vpc!r}")
        _teardown(lambda: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound")()

    ctx.on_cleanup(drop_vpc)
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert zones, "no available Availability Zone in the Region"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
        TagSpecifications=_spec("subnet", ctx),
    )["Subnet"]["SubnetId"]

    def drop_subnet(s=subnet_id) -> None:
        if in_vpc:
            raise AssertionError(f"subnet {s} left in place; still in it: {in_vpc!r}")
        _teardown(lambda: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")()

    ctx.on_cleanup(drop_subnet)

    tgw = ec2.create_transit_gateway(
        Description="sim2real connect peer gateway",
        Options={"TransitGatewayCidrBlocks": [_GATEWAY_CIDR]},
        TagSpecifications=_spec("transit-gateway", ctx),
    )["TransitGateway"]
    tgw_id, tgw_arn = tgw["TransitGatewayId"], tgw["TransitGatewayArn"]

    def tgw_items(t=tgw_id):
        return ec2.describe_transit_gateways(TransitGatewayIds=[t])["TransitGateways"]

    _ec2_resource(ctx, tgw_items, lambda t=tgw_id: ec2.delete_transit_gateway(TransitGatewayId=t),
                  "InvalidTransitGatewayID.NotFound", f"transit gateway {tgw_id}")

    gn_id = nm.create_global_network(Description="sim2real connect peers", Tags=_LABEL)[
        "GlobalNetwork"
    ]["GlobalNetworkId"]
    ctx.on_cleanup(
        _teardown(lambda g=gn_id: nm.delete_global_network(GlobalNetworkId=g), *_NM_GONE)
    )
    site_id = nm.create_site(GlobalNetworkId=gn_id, Tags=_LABEL)["Site"]["SiteId"]
    ctx.on_cleanup(
        _teardown(lambda s=site_id: nm.delete_site(GlobalNetworkId=gn_id, SiteId=s), *_NM_GONE)
    )
    device_id = nm.create_device(GlobalNetworkId=gn_id, SiteId=site_id, Tags=_LABEL)["Device"][
        "DeviceId"
    ]
    ctx.on_cleanup(
        _teardown(lambda d=device_id: nm.delete_device(GlobalNetworkId=gn_id, DeviceId=d),
                  *_NM_GONE)
    )
    link_id = nm.create_link(
        GlobalNetworkId=gn_id, SiteId=site_id, Tags=_LABEL,
        Bandwidth={"UploadSpeed": 10, "DownloadSpeed": 10},
    )["Link"]["LinkId"]
    ctx.on_cleanup(
        _teardown(lambda k=link_id: nm.delete_link(GlobalNetworkId=gn_id, LinkId=k), *_NM_GONE)
    )
    nm.associate_link(GlobalNetworkId=gn_id, DeviceId=device_id, LinkId=link_id)
    ctx.on_cleanup(
        _teardown(lambda: nm.disassociate_link(GlobalNetworkId=gn_id, DeviceId=device_id,
                                               LinkId=link_id), *_NM_GONE)
    )

    _settle(lambda: _state_of(tgw_items, "InvalidTransitGatewayID.NotFound"),
            lambda s: s == "available", "transit gateway", _bounded(ctx, _PROVISION_BUDGET_S))

    vpc_att = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw_id, VpcId=vpc_id, SubnetIds=[subnet_id],
        TagSpecifications=_spec("transit-gateway-attachment", ctx),
    )["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]

    def vpc_att_items(a=vpc_att):
        return ec2.describe_transit_gateway_vpc_attachments(TransitGatewayAttachmentIds=[a])[
            "TransitGatewayVpcAttachments"
        ]

    att_missing = "InvalidTransitGatewayAttachmentID.NotFound"
    _ec2_resource(ctx, vpc_att_items,
                  lambda a=vpc_att: ec2.delete_transit_gateway_vpc_attachment(
                      TransitGatewayAttachmentId=a),
                  att_missing, f"VPC attachment {vpc_att}", in_vpc)

    nm.register_transit_gateway(GlobalNetworkId=gn_id, TransitGatewayArn=tgw_arn)

    def registrations() -> list[dict]:
        return nm.get_transit_gateway_registrations(
            GlobalNetworkId=gn_id, TransitGatewayArns=[tgw_arn]
        )["TransitGatewayRegistrations"]

    def deregister(g=gn_id, arn=tgw_arn) -> None:
        _teardown(lambda: nm.deregister_transit_gateway(GlobalNetworkId=g, TransitGatewayArn=arn),
                  *_NM_GONE)()
        _settle(registrations, lambda regs: not regs, "deregistration", _TEARDOWN_WAIT_S)

    ctx.on_cleanup(deregister)

    _settle(lambda: _state_of(vpc_att_items, att_missing), lambda s: s == "available",
            "VPC attachment", _bounded(ctx, _PROVISION_BUDGET_S))

    connect_att = ec2.create_transit_gateway_connect(
        TransportTransitGatewayAttachmentId=vpc_att, Options={"Protocol": "gre"},
        TagSpecifications=_spec("transit-gateway-attachment", ctx),
    )["TransitGatewayConnect"]["TransitGatewayAttachmentId"]

    def connect_items(a=connect_att):
        return ec2.describe_transit_gateway_connects(TransitGatewayAttachmentIds=[a])[
            "TransitGatewayConnects"
        ]

    _ec2_resource(ctx, connect_items,
                  lambda a=connect_att: ec2.delete_transit_gateway_connect(
                      TransitGatewayAttachmentId=a),
                  att_missing, f"Connect attachment {connect_att}", in_vpc)
    _settle(lambda: _state_of(connect_items, att_missing), lambda s: s == "available",
            "Connect attachment", _bounded(ctx, _PROVISION_BUDGET_S))

    peer_id = ec2.create_transit_gateway_connect_peer(
        TransitGatewayAttachmentId=connect_att, PeerAddress="10.31.1.10",
        BgpOptions={"PeerAsn": 65010}, InsideCidrBlocks=["169.254.100.0/29"],
        TagSpecifications=_spec("transit-gateway-connect-peer", ctx),
    )["TransitGatewayConnectPeer"]["TransitGatewayConnectPeerId"]
    peer_missing = "InvalidTransitGatewayConnectPeerID.NotFound"

    def peer_items(p=peer_id):
        return ec2.describe_transit_gateway_connect_peers(TransitGatewayConnectPeerIds=[p])[
            "TransitGatewayConnectPeers"
        ]

    _ec2_resource(ctx, peer_items,
                  lambda p=peer_id: ec2.delete_transit_gateway_connect_peer(
                      TransitGatewayConnectPeerId=p),
                  peer_missing, f"Connect peer {peer_id}", in_vpc)

    _settle(registrations, lambda regs: bool(regs) and regs[0]["State"]["Code"] == "AVAILABLE",
            "transit gateway registration", _bounded(ctx, _PROVISION_BUDGET_S))
    _settle(lambda: _state_of(peer_items, peer_missing), lambda s: s == "available",
            "Connect peer", _bounded(ctx, _PROVISION_BUDGET_S))

    peer_arn = f"{tgw_arn.rsplit(':', 1)[0]}:transit-gateway-connect-peer/{peer_id}"

    def discovered_peers() -> list[str]:
        """Connect peer ARNs the global network has discovered on the registered gateway."""
        arns: list[str] = []
        for page in nm.get_paginator("get_network_resources").paginate(
            GlobalNetworkId=gn_id, RegisteredGatewayArn=tgw_arn,
            ResourceType="transit-gateway-connect-peer",
        ):
            arns.extend(r.get("ResourceArn", "") for r in page["NetworkResources"])
        return arns

    # Association needs the peer to be known to the global network, which lags EC2's state.
    _settle(discovered_peers, lambda arns: any(a.endswith(f"/{peer_id}") for a in arns),
            "Connect peer discovery", _bounded(ctx, _PROVISION_BUDGET_S))
    assert _peer_associations(nm, gn_id) == [], "associations listed before any was made"

    made = nm.associate_transit_gateway_connect_peer(
        GlobalNetworkId=gn_id, TransitGatewayConnectPeerArn=peer_arn, DeviceId=device_id,
        LinkId=link_id,
    )["TransitGatewayConnectPeerAssociation"]

    def disassociate(g=gn_id, arn=peer_arn) -> None:
        _teardown(lambda: nm.disassociate_transit_gateway_connect_peer(
            GlobalNetworkId=g, TransitGatewayConnectPeerArn=arn), *_NM_GONE)()
        _settle(lambda: _peer_associations(nm, g, TransitGatewayConnectPeerArns=[arn]),
                lambda found: not found, "Connect peer disassociation", _TEARDOWN_WAIT_S)

    ctx.on_cleanup(disassociate)
    ids = (made["TransitGatewayConnectPeerArn"], made["GlobalNetworkId"], made["DeviceId"],
           made["LinkId"])
    assert ids == (peer_arn, gn_id, device_id, link_id), f"AssociateTransitGatewayConnectPeer {made!r}"
    assert made["State"] in ("PENDING", "AVAILABLE"), f"association began in {made['State']!r}"

    listed = _settle(
        lambda: _peer_associations(nm, gn_id, TransitGatewayConnectPeerArns=[peer_arn]),
        lambda found: len(found) == 1 and found[0]["State"] == "AVAILABLE",
        "Connect peer association", _bounded(ctx, 300.0),
    )
    assert listed == [{"TransitGatewayConnectPeerArn": peer_arn, "GlobalNetworkId": gn_id,
                       "DeviceId": device_id, "LinkId": link_id, "State": "AVAILABLE"}], (
        f"the filtered association read returned {listed!r}"
    )
    every = _peer_associations(nm, gn_id)
    assert [a["TransitGatewayConnectPeerArn"] for a in every] == [peer_arn], (
        f"the global network's unfiltered association list was {every!r}"
    )

    gone = nm.disassociate_transit_gateway_connect_peer(
        GlobalNetworkId=gn_id, TransitGatewayConnectPeerArn=peer_arn
    )["TransitGatewayConnectPeerAssociation"]
    assert (gone["TransitGatewayConnectPeerArn"], gone["DeviceId"], gone["LinkId"]) == (
        peer_arn, device_id, link_id), f"DisassociateTransitGatewayConnectPeer returned {gone!r}"
    assert gone["State"] in ("DELETING", "DELETED"), f"disassociation began in {gone['State']!r}"

    remaining = _settle(lambda: _peer_associations(nm, gn_id), lambda found: not found,
                        "association removal", _bounded(ctx, 300.0))
    assert remaining == [], f"associations still listed after disassociation: {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
