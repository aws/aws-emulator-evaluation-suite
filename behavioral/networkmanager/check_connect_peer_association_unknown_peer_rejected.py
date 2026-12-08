"""connect-peer-association-unknown-peer-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connect-peer-association-unknown-peer-rejected"
GROUP = "connect-peer-associations"
SERVICES = ["networkmanager"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_GONE = ("ResourceNotFoundException",)
_TGW_GONE = "InvalidTransitGatewayID.NotFound"
_ATT_GONE = "InvalidTransitGatewayAttachmentID.NotFound"
_PEER_GONE = "InvalidTransitGatewayConnectPeerID.NotFound"
_NOT_FOUND = ("ResourceNotFoundException", "Resource not found.")
_UNKNOWN_PEER_ID = "tgw-connect-peer-0123456789abcdef0"
_CAP_S = 900.0
_CLEANUP_WAIT_S = 420.0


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _wait_for(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``, backing off from 2 s up to 15 s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f} s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _budget(ctx, cap: float) -> float:
    """A wait bound under what is left of the run, keeping room for teardown, with a floor."""
    left = ctx.time_left()
    return cap if left is None else max(60.0, min(cap, left - 480.0))


def _ec2_state(describe, missing: str) -> str:
    try:
        items = describe()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == missing:
            return "deleted"
        raise
    return items[0]["State"] if items else "deleted"


def _associations(nm, gn_id: str, **kw) -> list[dict]:
    out: list[dict] = []
    for page in nm.get_paginator("get_transit_gateway_connect_peer_associations").paginate(
        GlobalNetworkId=gn_id, **kw
    ):
        out.extend(page["TransitGatewayConnectPeerAssociations"])
    return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Connect peer id that does not exist is refused association with and disassociation from
    a device, while a real Connect peer on the same device associates and stays the only listing.
    """
    ec2 = ctx.client("ec2")
    nm = ctx.client("networkmanager")
    held: dict = {}

    def guarded(what: str, describe, delete, missing: str) -> None:
        """Register a delete that waits out pending states and confirms the resource is gone."""
        held[what] = "not confirmed deleted"

        def drop() -> None:
            state = _wait_for(lambda: _ec2_state(describe, missing),
                              lambda s: s not in ("pending", "initiating", "modifying"),
                              f"{what} before delete", _CLEANUP_WAIT_S)
            if state != "deleted":
                _teardown(delete, missing)()
            _wait_for(lambda: _ec2_state(describe, missing), lambda s: s == "deleted",
                      f"{what} delete", _CLEANUP_WAIT_S)
            held.pop(what, None)

        ctx.on_cleanup(drop)

    tag_name = ctx.unique_name("sim2real-behav-nmup-")

    def spec(kind: str) -> list[dict]:
        return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": tag_name}, *_TAGS]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.47.0.0/16", TagSpecifications=spec("vpc"))["Vpc"][
        "VpcId"
    ]

    def drop_vpc() -> None:
        if held:
            raise AssertionError(f"VPC {vpc_id} kept; resources still in it: {held!r}")
        _teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound")()

    ctx.on_cleanup(drop_vpc)
    zone = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )[0]
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.47.4.0/24", AvailabilityZone=zone,
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]

    def drop_subnet() -> None:
        if held:
            raise AssertionError(f"subnet {subnet_id} kept; resources still in it: {held!r}")
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")()

    ctx.on_cleanup(drop_subnet)

    tgw = ec2.create_transit_gateway(
        Description="connect peer refusal gateway",
        Options={"TransitGatewayCidrBlocks": ["10.147.0.0/24"]},
        TagSpecifications=spec("transit-gateway"),
    )["TransitGateway"]
    tgw_id, tgw_arn = tgw["TransitGatewayId"], tgw["TransitGatewayArn"]
    assert tgw_id.startswith("tgw-") and tgw_arn.endswith(f":transit-gateway/{tgw_id}"), tgw

    def tgw_items():
        return ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]

    guarded(f"transit gateway {tgw_id}", tgw_items,
            lambda: ec2.delete_transit_gateway(TransitGatewayId=tgw_id), _TGW_GONE)

    gn = nm.create_global_network(Description="connect peer refusal", Tags=_TAGS)[
        "GlobalNetwork"
    ]
    gn_id = gn["GlobalNetworkId"]
    assert gn_id.startswith("global-network-"), gn
    ctx.on_cleanup(_teardown(lambda: nm.delete_global_network(GlobalNetworkId=gn_id), *_GONE))
    site_id = nm.create_site(GlobalNetworkId=gn_id, Tags=_TAGS)["Site"]["SiteId"]
    ctx.on_cleanup(
        _teardown(lambda: nm.delete_site(GlobalNetworkId=gn_id, SiteId=site_id), *_GONE)
    )
    device_id = nm.create_device(GlobalNetworkId=gn_id, SiteId=site_id, Tags=_TAGS)["Device"][
        "DeviceId"
    ]
    assert device_id.startswith("device-"), device_id
    ctx.on_cleanup(
        _teardown(lambda: nm.delete_device(GlobalNetworkId=gn_id, DeviceId=device_id), *_GONE)
    )

    _wait_for(lambda: _ec2_state(tgw_items, _TGW_GONE), lambda s: s == "available",
              "transit gateway", _budget(ctx, _CAP_S))

    vpc_att = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw_id, VpcId=vpc_id, SubnetIds=[subnet_id],
        TagSpecifications=spec("transit-gateway-attachment"),
    )["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]
    assert vpc_att.startswith("tgw-attach-"), vpc_att

    def vpc_att_items():
        return ec2.describe_transit_gateway_vpc_attachments(
            TransitGatewayAttachmentIds=[vpc_att])["TransitGatewayVpcAttachments"]

    guarded(f"VPC attachment {vpc_att}", vpc_att_items,
            lambda: ec2.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=vpc_att),
            _ATT_GONE)

    nm.register_transit_gateway(GlobalNetworkId=gn_id, TransitGatewayArn=tgw_arn)

    def registered() -> list[dict]:
        return nm.get_transit_gateway_registrations(
            GlobalNetworkId=gn_id, TransitGatewayArns=[tgw_arn])["TransitGatewayRegistrations"]

    def deregister() -> None:
        _teardown(lambda: nm.deregister_transit_gateway(GlobalNetworkId=gn_id,
                                                        TransitGatewayArn=tgw_arn), *_GONE)()
        _wait_for(registered, lambda regs: not regs, "deregistration", _CLEANUP_WAIT_S)

    ctx.on_cleanup(deregister)

    _wait_for(lambda: _ec2_state(vpc_att_items, _ATT_GONE), lambda s: s == "available",
              "VPC attachment", _budget(ctx, _CAP_S))

    connect_att = ec2.create_transit_gateway_connect(
        TransportTransitGatewayAttachmentId=vpc_att, Options={"Protocol": "gre"},
        TagSpecifications=spec("transit-gateway-attachment"),
    )["TransitGatewayConnect"]["TransitGatewayAttachmentId"]
    assert connect_att.startswith("tgw-attach-"), connect_att

    def connect_items():
        return ec2.describe_transit_gateway_connects(
            TransitGatewayAttachmentIds=[connect_att])["TransitGatewayConnects"]

    guarded(f"Connect attachment {connect_att}", connect_items,
            lambda: ec2.delete_transit_gateway_connect(TransitGatewayAttachmentId=connect_att),
            _ATT_GONE)
    _wait_for(lambda: _ec2_state(connect_items, _ATT_GONE), lambda s: s == "available",
              "Connect attachment", _budget(ctx, _CAP_S))

    peer_id = ec2.create_transit_gateway_connect_peer(
        TransitGatewayAttachmentId=connect_att, PeerAddress="10.47.4.20",
        BgpOptions={"PeerAsn": 65020}, InsideCidrBlocks=["169.254.120.0/29"],
        TagSpecifications=spec("transit-gateway-connect-peer"),
    )["TransitGatewayConnectPeer"]["TransitGatewayConnectPeerId"]
    assert peer_id.startswith("tgw-connect-peer-") and peer_id != _UNKNOWN_PEER_ID, peer_id

    def peer_items():
        return ec2.describe_transit_gateway_connect_peers(
            TransitGatewayConnectPeerIds=[peer_id])["TransitGatewayConnectPeers"]

    guarded(f"Connect peer {peer_id}", peer_items,
            lambda: ec2.delete_transit_gateway_connect_peer(TransitGatewayConnectPeerId=peer_id),
            _PEER_GONE)

    _wait_for(registered, lambda regs: bool(regs) and regs[0]["State"]["Code"] == "AVAILABLE",
              "transit gateway registration", _budget(ctx, _CAP_S))
    _wait_for(lambda: _ec2_state(peer_items, _PEER_GONE), lambda s: s == "available",
              "Connect peer", _budget(ctx, _CAP_S))

    arn_prefix = tgw_arn.rsplit(":", 1)[0]
    peer_arn = f"{arn_prefix}:transit-gateway-connect-peer/{peer_id}"
    unknown_arn = f"{arn_prefix}:transit-gateway-connect-peer/{_UNKNOWN_PEER_ID}"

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
    _wait_for(discovered_peers, lambda arns: any(a.endswith(f"/{peer_id}") for a in arns),
              "Connect peer discovery", _budget(ctx, _CAP_S))

    # Positive control: the real peer associates with the device.
    made = nm.associate_transit_gateway_connect_peer(
        GlobalNetworkId=gn_id, TransitGatewayConnectPeerArn=peer_arn, DeviceId=device_id,
    )["TransitGatewayConnectPeerAssociation"]

    def disassociate() -> None:
        _teardown(lambda: nm.disassociate_transit_gateway_connect_peer(
            GlobalNetworkId=gn_id, TransitGatewayConnectPeerArn=peer_arn), *_GONE)()
        _wait_for(lambda: _associations(nm, gn_id, TransitGatewayConnectPeerArns=[peer_arn]),
                  lambda found: not found, "Connect peer disassociation", _CLEANUP_WAIT_S)

    ctx.on_cleanup(disassociate)
    assert (made["TransitGatewayConnectPeerArn"], made["DeviceId"]) == (peer_arn, device_id), (
        f"AssociateTransitGatewayConnectPeer returned {made!r}"
    )
    _wait_for(lambda: _associations(nm, gn_id, TransitGatewayConnectPeerArns=[peer_arn]),
              lambda found: len(found) == 1 and found[0]["State"] == "AVAILABLE",
              "Connect peer association", _budget(ctx, 300.0))

    # The same call on a peer id of the same shape that does not exist is refused.
    got = _refusal(
        lambda: nm.associate_transit_gateway_connect_peer(
            GlobalNetworkId=gn_id, TransitGatewayConnectPeerArn=unknown_arn, DeviceId=device_id
        )
    )
    assert got == _NOT_FOUND, f"associating an unknown Connect peer gave {got!r}"

    listed = [(a["TransitGatewayConnectPeerArn"], a["DeviceId"], a["State"])
              for a in _associations(nm, gn_id)]
    assert listed == [(peer_arn, device_id, "AVAILABLE")], (
        f"after the refusal the global network listed {listed!r}"
    )
    filtered = _associations(nm, gn_id, TransitGatewayConnectPeerArns=[unknown_arn])
    assert filtered == [], f"a read filtered to the unknown peer listed {filtered!r}"

    got = _refusal(
        lambda: nm.disassociate_transit_gateway_connect_peer(
            GlobalNetworkId=gn_id, TransitGatewayConnectPeerArn=unknown_arn
        )
    )
    assert got == _NOT_FOUND, f"disassociating an unknown Connect peer gave {got!r}"
    kept = _associations(nm, gn_id, TransitGatewayConnectPeerArns=[peer_arn])
    assert [(a["DeviceId"], a["State"]) for a in kept] == [(device_id, "AVAILABLE")], (
        f"the refused disassociation changed the real peer's association to {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
