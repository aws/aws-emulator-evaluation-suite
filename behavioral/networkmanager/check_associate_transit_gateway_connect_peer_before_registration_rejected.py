"""associate-transit-gateway-connect-peer-before-registration-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-transit-gateway-connect-peer-before-registration-rejected"
GROUP = "transit-gateway-connect-peer"
SERVICES = ["networkmanager"]

_WAIT_BUDGET_S = 900.0
_TAG = [{"Key": "sim2real", "Value": "connect-peer-association"}]
_NOT_FOUND = "ResourceNotFoundException"
_NOT_FOUND_MSG = "Resource not found."


def _deadline(ctx, budget_s: float) -> float:
    """A monotonic deadline inside both this wait's budget and the runner's remaining time."""
    left = ctx.time_left()
    usable = budget_s if left is None else max(30.0, left - 30.0)
    return time.monotonic() + min(budget_s, usable)


def _poll(ctx, read, done, what: str, budget_s: float = _WAIT_BUDGET_S):
    """Re-read until ``done(value)`` holds, failing with the last value seen."""
    deadline = _deadline(ctx, budget_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle; last value {value!r}")
        time.sleep(2)


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _quietly_gone(undo, *gone_codes: str) -> None:
    """Run ``undo`` and accept only the resource's own not-found codes as already deleted."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone_codes:
            raise


def _peer_associations(nm, gn_id: str, peer_arn: str) -> list:
    pages = nm.get_paginator("get_transit_gateway_connect_peer_associations").paginate(
        GlobalNetworkId=gn_id, TransitGatewayConnectPeerArns=[peer_arn]
    )
    return [a for page in pages for a in page["TransitGatewayConnectPeerAssociations"]]


def _all_peer_arns(nm, gn_id: str) -> set:
    pages = nm.get_paginator("get_transit_gateway_connect_peer_associations").paginate(
        GlobalNetworkId=gn_id
    )
    return {a["TransitGatewayConnectPeerArn"] for p in pages for a in p["TransitGatewayConnectPeerAssociations"]}


def _build_inventory(ctx, nm) -> tuple[str, str, str]:
    """A global network holding one site, one device and one link attached to that device."""
    gn_id = nm.create_global_network(
        Description=ctx.unique_name("sim2real-behav-gn-"), Tags=_TAG
    )["GlobalNetwork"]["GlobalNetworkId"]
    assert re.fullmatch(r"global-network-[0-9a-f]{8,17}", gn_id), f"global network id {gn_id!r}"

    def drop_global_network():
        _quietly_gone(lambda: nm.delete_global_network(GlobalNetworkId=gn_id), _NOT_FOUND)
        _poll(
            ctx,
            lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"],
            lambda found: not found or found[0]["State"] == "DELETED",
            "global network deletion",
            300.0,
        )

    ctx.on_cleanup(drop_global_network)
    _poll(
        ctx,
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"][0]["State"],
        lambda s: s == "AVAILABLE",
        "global network",
    )

    site_id = nm.create_site(GlobalNetworkId=gn_id, Description="branch office", Tags=_TAG)["Site"]["SiteId"]
    assert re.fullmatch(r"site-[0-9a-f]{8,17}", site_id), f"site id {site_id!r}"
    ctx.on_cleanup(
        lambda: _quietly_gone(lambda: nm.delete_site(GlobalNetworkId=gn_id, SiteId=site_id), _NOT_FOUND)
    )

    device_id = nm.create_device(
        GlobalNetworkId=gn_id, SiteId=site_id, Description="edge router", Tags=_TAG
    )["Device"]["DeviceId"]
    assert re.fullmatch(r"device-[0-9a-f]{8,17}", device_id), f"device id {device_id!r}"

    def drop_device():
        _quietly_gone(lambda: nm.delete_device(GlobalNetworkId=gn_id, DeviceId=device_id), _NOT_FOUND)
        _poll(
            ctx,
            lambda: nm.get_devices(GlobalNetworkId=gn_id, DeviceIds=[device_id])["Devices"],
            lambda found: not found,
            "device deletion",
            300.0,
        )

    ctx.on_cleanup(drop_device)

    link_id = nm.create_link(
        GlobalNetworkId=gn_id,
        SiteId=site_id,
        Bandwidth={"UploadSpeed": 20, "DownloadSpeed": 50},
        Description="primary circuit",
        Tags=_TAG,
    )["Link"]["LinkId"]
    assert re.fullmatch(r"link-[0-9a-f]{8,17}", link_id), f"link id {link_id!r}"

    def drop_link():
        _quietly_gone(lambda: nm.delete_link(GlobalNetworkId=gn_id, LinkId=link_id), _NOT_FOUND)
        _poll(
            ctx,
            lambda: nm.get_links(GlobalNetworkId=gn_id, LinkIds=[link_id])["Links"],
            lambda found: not found,
            "link deletion",
            300.0,
        )

    ctx.on_cleanup(drop_link)
    _poll(
        ctx,
        lambda: nm.get_devices(GlobalNetworkId=gn_id, DeviceIds=[device_id])["Devices"][0]["State"],
        lambda s: s == "AVAILABLE",
        "device",
    )
    _poll(
        ctx,
        lambda: nm.get_links(GlobalNetworkId=gn_id, LinkIds=[link_id])["Links"][0]["State"],
        lambda s: s == "AVAILABLE",
        "link",
    )

    nm.associate_link(GlobalNetworkId=gn_id, DeviceId=device_id, LinkId=link_id)

    def live_link_associations():
        found = nm.get_link_associations(GlobalNetworkId=gn_id, DeviceId=device_id)["LinkAssociations"]
        return [a for a in found if a["LinkAssociationState"] != "DELETED"]

    def drop_link_association():
        _quietly_gone(
            lambda: nm.disassociate_link(GlobalNetworkId=gn_id, DeviceId=device_id, LinkId=link_id),
            _NOT_FOUND,
        )
        _poll(ctx, live_link_associations, lambda found: not found, "link disassociation", 300.0)

    ctx.on_cleanup(drop_link_association)
    _poll(
        ctx,
        lambda: [a["LinkAssociationState"] for a in live_link_associations()],
        lambda states: states == ["AVAILABLE"],
        "link association",
    )
    return gn_id, device_id, link_id


def _build_connect_peer(ctx, ec2) -> tuple[str, str]:
    """A transit gateway with a GRE Connect attachment over its own VPC, and one Connect peer.

    Returns the gateway ARN and the peer ARN. Nothing in the VPC outlives a failed teardown of
    its attachment: the subnet and VPC then stay in place and their teardown names why.
    """
    held = []
    vpc_id = ec2.create_vpc(
        CidrBlock="10.52.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [*_TAG, {"Key": "Name", "Value": ctx.unique_name("sim2real-behav-vpc-")}]}],
    )["Vpc"]["VpcId"]
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"vpc id {vpc_id!r}"

    def drop_vpc():
        if held:
            raise AssertionError(f"VPC {vpc_id} left in place while {held[0]}")
        _quietly_gone(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound")

    ctx.on_cleanup(drop_vpc)

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reports no available Availability Zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.52.4.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}],
    )["Subnet"]["SubnetId"]
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"subnet id {subnet_id!r}"

    def drop_subnet():
        if held:
            raise AssertionError(f"subnet {subnet_id} left in place while {held[0]}")
        for attempt in range(8):
            try:
                ec2.delete_subnet(SubnetId=subnet_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "InvalidSubnetID.NotFound":
                    return
                # The attachment's network interfaces can outlive its deleted state briefly.
                if code != "DependencyViolation" or attempt == 7:
                    raise
                time.sleep(2**attempt)

    ctx.on_cleanup(drop_subnet)

    gateway = ec2.create_transit_gateway(
        Description="connect peer gateway",
        Options={"TransitGatewayCidrBlocks": ["10.200.0.0/24"]},
        TagSpecifications=[{"ResourceType": "transit-gateway", "Tags": _TAG}],
    )["TransitGateway"]
    tgw_id, tgw_arn = gateway["TransitGatewayId"], gateway["TransitGatewayArn"]
    assert re.fullmatch(r"tgw-[0-9a-f]{8,17}", tgw_id), f"transit gateway id {tgw_id!r}"
    assert re.fullmatch(rf"arn:[a-z-]+:ec2:{ctx.region}:\d{{12}}:transit-gateway/{tgw_id}", tgw_arn), (
        f"transit gateway ARN {tgw_arn!r}"
    )

    def gateway_state():
        found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
        return found[0]["State"] if found else "deleted"

    def drop_gateway():
        _poll(ctx, gateway_state, lambda s: s not in ("pending", "modifying"), "transit gateway settle")
        _quietly_gone(
            lambda: ec2.delete_transit_gateway(TransitGatewayId=tgw_id), "InvalidTransitGatewayID.NotFound"
        )
        _poll(ctx, gateway_state, lambda s: s == "deleted", "transit gateway deletion")

    ctx.on_cleanup(drop_gateway)
    _poll(ctx, gateway_state, lambda s: s == "available", "transit gateway")

    vpc_attachment = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw_id,
        VpcId=vpc_id,
        SubnetIds=[subnet_id],
        TagSpecifications=[{"ResourceType": "transit-gateway-attachment", "Tags": _TAG}],
    )["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]
    assert re.fullmatch(r"tgw-attach-[0-9a-f]{8,17}", vpc_attachment), f"attachment id {vpc_attachment!r}"

    def vpc_attachment_state():
        found = ec2.describe_transit_gateway_vpc_attachments(
            TransitGatewayAttachmentIds=[vpc_attachment]
        )["TransitGatewayVpcAttachments"]
        return found[0]["State"] if found else "deleted"

    def drop_vpc_attachment():
        try:
            _poll(
                ctx,
                vpc_attachment_state,
                lambda s: s not in ("initiating", "initiatingRequest", "pending", "pendingAcceptance", "modifying"),
                "VPC attachment settle",
            )
            _quietly_gone(
                lambda: ec2.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=vpc_attachment),
                "InvalidTransitGatewayAttachmentID.NotFound",
            )
            _poll(ctx, vpc_attachment_state, lambda s: s == "deleted", "VPC attachment deletion")
        except (ClientError, AssertionError):
            held.append(f"transit gateway VPC attachment {vpc_attachment} is {vpc_attachment_state()}")
            raise

    ctx.on_cleanup(drop_vpc_attachment)
    _poll(ctx, vpc_attachment_state, lambda s: s == "available", "VPC attachment")

    connect_attachment = ec2.create_transit_gateway_connect(
        TransportTransitGatewayAttachmentId=vpc_attachment,
        Options={"Protocol": "gre"},
        TagSpecifications=[{"ResourceType": "transit-gateway-attachment", "Tags": _TAG}],
    )["TransitGatewayConnect"]["TransitGatewayAttachmentId"]
    assert re.fullmatch(r"tgw-attach-[0-9a-f]{8,17}", connect_attachment), (
        f"Connect attachment id {connect_attachment!r}"
    )

    def connect_state():
        found = ec2.describe_transit_gateway_connects(
            TransitGatewayAttachmentIds=[connect_attachment]
        )["TransitGatewayConnects"]
        return found[0]["State"] if found else "deleted"

    def drop_connect():
        _poll(ctx, connect_state, lambda s: s not in ("initiating", "pending", "modifying"), "Connect settle")
        _quietly_gone(
            lambda: ec2.delete_transit_gateway_connect(TransitGatewayAttachmentId=connect_attachment),
            "InvalidTransitGatewayAttachmentID.NotFound",
        )
        _poll(ctx, connect_state, lambda s: s == "deleted", "Connect attachment deletion")

    ctx.on_cleanup(drop_connect)
    _poll(ctx, connect_state, lambda s: s == "available", "Connect attachment")

    peer_id = ec2.create_transit_gateway_connect_peer(
        TransitGatewayAttachmentId=connect_attachment,
        PeerAddress="10.52.4.20",
        BgpOptions={"PeerAsn": 64720},
        InsideCidrBlocks=["169.254.120.0/29"],
        TagSpecifications=[{"ResourceType": "transit-gateway-connect-peer", "Tags": _TAG}],
    )["TransitGatewayConnectPeer"]["TransitGatewayConnectPeerId"]
    assert re.fullmatch(r"tgw-connect-peer-[0-9a-f]{8,17}", peer_id), f"Connect peer id {peer_id!r}"

    def peer_state():
        found = ec2.describe_transit_gateway_connect_peers(
            TransitGatewayConnectPeerIds=[peer_id]
        )["TransitGatewayConnectPeers"]
        return found[0]["State"] if found else "deleted"

    def drop_peer():
        _poll(ctx, peer_state, lambda s: s != "pending", "Connect peer settle")
        _quietly_gone(
            lambda: ec2.delete_transit_gateway_connect_peer(TransitGatewayConnectPeerId=peer_id),
            "InvalidTransitGatewayConnectPeerID.NotFound",
        )
        _poll(ctx, peer_state, lambda s: s == "deleted", "Connect peer deletion")

    ctx.on_cleanup(drop_peer)
    settled = _poll(ctx, peer_state, lambda s: s != "pending", "Connect peer")
    assert settled == "available", f"Connect peer reached {settled!r}, expected 'available'"

    # The peer's ARN is the gateway's ARN with the resource part swapped.
    arn_head = tgw_arn.split(":", 5)[:5]
    return tgw_arn, ":".join([*arn_head, f"transit-gateway-connect-peer/{peer_id}"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Connect peer on a gateway not registered in the global network cannot be associated.

    Once the gateway is registered the identical call succeeds, binds the peer to the device and
    link, repeats harmlessly, and disassociation removes it so a second disassociate is not found.

    Reference: https://docs.aws.amazon.com/networkmanager/latest/APIReference/API_AssociateTransitGatewayConnectPeer.html
    """
    nm = ctx.client("networkmanager")
    ec2 = ctx.client("ec2")
    gn_id, device_id, link_id = _build_inventory(ctx, nm)
    tgw_arn, peer_arn = _build_connect_peer(ctx, ec2)

    def associate():
        return nm.associate_transit_gateway_connect_peer(
            GlobalNetworkId=gn_id, TransitGatewayConnectPeerArn=peer_arn, DeviceId=device_id, LinkId=link_id
        )["TransitGatewayConnectPeerAssociation"]

    code, message = _error(associate)
    assert (code, message) == (_NOT_FOUND, _NOT_FOUND_MSG), (
        f"associating a peer whose gateway is unregistered gave {code!r} {message!r}"
    )
    assert _peer_associations(nm, gn_id, peer_arn) == [], (
        f"the refused association is listed: {_peer_associations(nm, gn_id, peer_arn)!r}"
    )

    nm.register_transit_gateway(GlobalNetworkId=gn_id, TransitGatewayArn=tgw_arn)

    def live_registrations():
        found = nm.get_transit_gateway_registrations(
            GlobalNetworkId=gn_id, TransitGatewayArns=[tgw_arn]
        )["TransitGatewayRegistrations"]
        return [r for r in found if r["State"]["Code"] != "DELETED"]

    def deregister():
        _quietly_gone(
            lambda: nm.deregister_transit_gateway(GlobalNetworkId=gn_id, TransitGatewayArn=tgw_arn), _NOT_FOUND
        )
        _poll(ctx, live_registrations, lambda found: not found, "transit gateway deregistration", 600.0)

    ctx.on_cleanup(deregister)
    registered = _poll(
        ctx,
        lambda: [r["State"]["Code"] for r in live_registrations()],
        lambda codes: codes and codes[0] in ("AVAILABLE", "FAILED"),
        "transit gateway registration",
        600.0,
    )
    assert registered == ["AVAILABLE"], f"registration reached {registered!r}"

    created = associate()

    def disassociate_peer():
        _quietly_gone(
            lambda: nm.disassociate_transit_gateway_connect_peer(
                GlobalNetworkId=gn_id, TransitGatewayConnectPeerArn=peer_arn
            ),
            _NOT_FOUND,
        )
        _poll(
            ctx,
            lambda: [a for a in _peer_associations(nm, gn_id, peer_arn) if a["State"] != "DELETED"],
            lambda found: not found,
            "Connect peer disassociation",
            300.0,
        )

    ctx.on_cleanup(disassociate_peer)
    echoed = {k: created.get(k) for k in ("TransitGatewayConnectPeerArn", "GlobalNetworkId", "DeviceId", "LinkId")}
    assert echoed == {
        "TransitGatewayConnectPeerArn": peer_arn,
        "GlobalNetworkId": gn_id,
        "DeviceId": device_id,
        "LinkId": link_id,
    }, f"the association answer echoed {echoed!r}"
    assert created.get("State") in ("PENDING", "AVAILABLE"), f"a new association reported {created.get('State')!r}"

    listed = _poll(
        ctx,
        lambda: _peer_associations(nm, gn_id, peer_arn),
        lambda found: len(found) == 1 and found[0]["State"] == "AVAILABLE",
        "Connect peer association",
        300.0,
    )
    assert (listed[0]["DeviceId"], listed[0]["LinkId"]) == (device_id, link_id), (
        f"the association binds device and link {listed[0]!r}"
    )
    assert peer_arn in _all_peer_arns(nm, gn_id), "an unfiltered read of the global network omits the peer"

    repeated = associate()
    assert (repeated["DeviceId"], repeated["LinkId"]) == (device_id, link_id), (
        f"repeating the identical association answered {repeated!r}"
    )
    after_repeat = _peer_associations(nm, gn_id, peer_arn)
    assert [(a["DeviceId"], a["LinkId"], a["State"]) for a in after_repeat] == [(device_id, link_id, "AVAILABLE")], (
        f"after a repeated association the peer lists {after_repeat!r}"
    )

    removed = nm.disassociate_transit_gateway_connect_peer(
        GlobalNetworkId=gn_id, TransitGatewayConnectPeerArn=peer_arn
    )["TransitGatewayConnectPeerAssociation"]
    assert (removed["TransitGatewayConnectPeerArn"], removed["DeviceId"]) == (peer_arn, device_id), (
        f"the disassociation answer named {removed!r}"
    )
    _poll(
        ctx,
        lambda: [a for a in _peer_associations(nm, gn_id, peer_arn) if a["State"] != "DELETED"],
        lambda found: not found,
        "Connect peer disassociation",
        300.0,
    )
    code, message = _error(
        lambda: nm.disassociate_transit_gateway_connect_peer(GlobalNetworkId=gn_id, TransitGatewayConnectPeerArn=peer_arn)
    )
    assert (code, message) == (_NOT_FOUND, _NOT_FOUND_MSG), (
        f"disassociating a peer that is no longer associated gave {code!r} {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
