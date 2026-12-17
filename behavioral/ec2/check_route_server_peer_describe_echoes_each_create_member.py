"""route-server-peer-describe-echoes-each-create-member."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route-server-peer-describe-echoes-each-create-member"
GROUP = "relation"
SERVICES = ["ec2"]

_VPC_CIDR = "10.71.0.0/16"
_SUBNET_CIDR = "10.71.4.0/24"
_BFD_PEER = "10.71.4.21"
_DEFAULT_PEER = "10.71.4.22"


def _tagspec(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _wait_for(read, done, what, budget_s=300.0):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _ignore_missing(call, *codes):
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _retry_dependency(call, budget_s=300.0):
    """Delete a network resource once the async deletes above it have released it."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    for _ in range(10):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 60.0)
    call()


def _peer(ec2, peer_id):
    return ec2.describe_route_server_peers(RouteServerPeerIds=[peer_id])["RouteServerPeers"]


def _delete_peer(ec2, peer_id):
    _ignore_missing(lambda: ec2.delete_route_server_peer(RouteServerPeerId=peer_id), "InvalidRouteServerPeerId.NotFound")
    _wait_for(lambda: _peer(ec2, peer_id), lambda p: not p or p[0]["State"] == "deleted", "peer deleted")


def _delete_endpoint(ec2, ep_id):
    def read():
        return ec2.describe_route_server_endpoints(RouteServerEndpointIds=[ep_id])["RouteServerEndpoints"]

    _ignore_missing(
        lambda: ec2.delete_route_server_endpoint(RouteServerEndpointId=ep_id),
        "InvalidRouteServerEndpointId.NotFound",
    )
    _wait_for(read, lambda e: not e or e[0]["State"] == "deleted", "endpoint deleted")


def _associations(ec2, rs_id):
    try:
        return ec2.get_route_server_associations(RouteServerId=rs_id)["RouteServerAssociations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidRouteServerId.NotAssociated":
            return []
        raise


def _disassociate(ec2, rs_id, vpc_id):
    _ignore_missing(
        lambda: ec2.disassociate_route_server(RouteServerId=rs_id, VpcId=vpc_id),
        "InvalidRouteServerId.NotAssociated",
    )
    _wait_for(lambda: _associations(ec2, rs_id), lambda a: a == [], "association removed")


def _delete_route_server(ec2, rs_id):
    def read():
        return ec2.describe_route_servers(RouteServerIds=[rs_id])["RouteServers"]

    _ignore_missing(lambda: ec2.delete_route_server(RouteServerId=rs_id), "InvalidRouteServerId.NotFound")
    _wait_for(read, lambda r: not r or r[0]["State"] == "deleted", "route server deleted")


def _create_peer(ctx, ec2, ep_id, address, bgp, name):
    peer = ec2.create_route_server_peer(
        RouteServerEndpointId=ep_id,
        PeerAddress=address,
        BgpOptions=bgp,
        TagSpecifications=_tagspec("route-server-peer", name),
    )["RouteServerPeer"]
    peer_id = peer["RouteServerPeerId"]
    ctx.on_cleanup(lambda: _delete_peer(ec2, peer_id))
    assert re.fullmatch(r"rsp-[0-9a-f]+", peer_id), f"CreateRouteServerPeer returned id {peer_id!r}, not an rsp- id"
    return peer_id


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeRouteServerPeers returns each member CreateRouteServerPeer set, with the value it
    was given, and the endpoint's route server, VPC and subnet; an omitted liveness is bgp-keepalive.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/route-server-tutorial-create-peer.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-rspeer-")
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region reports no available Availability Zone"

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc_id)))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}, not a vpc- id"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0], TagSpecifications=_tagspec("subnet", name)
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet_id)))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"CreateSubnet returned SubnetId {subnet_id!r}, not a subnet- id"

    rs_id = ec2.create_route_server(
        AmazonSideAsn=64512, TagSpecifications=_tagspec("route-server", name)
    )["RouteServer"]["RouteServerId"]
    ctx.on_cleanup(lambda: _delete_route_server(ec2, rs_id))
    assert re.fullmatch(r"rs-[0-9a-f]+", rs_id), f"CreateRouteServer returned id {rs_id!r}, not an rs- id"
    _wait_for(
        lambda: ec2.describe_route_servers(RouteServerIds=[rs_id])["RouteServers"][0]["State"],
        lambda s: s == "available",
        "route server available",
    )

    ec2.associate_route_server(RouteServerId=rs_id, VpcId=vpc_id)
    ctx.on_cleanup(lambda: _disassociate(ec2, rs_id, vpc_id))
    _wait_for(
        lambda: [a["State"] for a in _associations(ec2, rs_id) if a["VpcId"] == vpc_id],
        lambda s: s == ["associated"],
        "VPC associated",
    )

    ep_id = ec2.create_route_server_endpoint(
        RouteServerId=rs_id, SubnetId=subnet_id, TagSpecifications=_tagspec("route-server-endpoint", name)
    )["RouteServerEndpoint"]["RouteServerEndpointId"]
    ctx.on_cleanup(lambda: _delete_endpoint(ec2, ep_id))
    assert re.fullmatch(r"rse-[0-9a-f]+", ep_id), f"CreateRouteServerEndpoint returned id {ep_id!r}, not an rse- id"
    _wait_for(
        lambda: ec2.describe_route_server_endpoints(RouteServerEndpointIds=[ep_id])["RouteServerEndpoints"][0]["State"],
        lambda s: s == "available",
        "endpoint available",
    )

    bfd_id = _create_peer(
        ctx, ec2, ep_id, _BFD_PEER, {"PeerAsn": 65021, "PeerLivenessDetection": "bfd"}, name + "-bfd"
    )
    plain_id = _create_peer(ctx, ec2, ep_id, _DEFAULT_PEER, {"PeerAsn": 4200000021}, name + "-plain")

    for peer_id in (bfd_id, plain_id):
        _wait_for(lambda pid=peer_id: _peer(ec2, pid)[0]["State"], lambda s: s == "available", f"peer {peer_id} available")

    listed = {
        p["RouteServerPeerId"]: p
        for p in ec2.describe_route_server_peers(RouteServerPeerIds=[bfd_id, plain_id])["RouteServerPeers"]
    }
    assert sorted(listed) == sorted([bfd_id, plain_id]), f"describe by both ids returned {sorted(listed)!r}"

    expected = {
        bfd_id: (_BFD_PEER, 65021, "bfd", name + "-bfd"),
        plain_id: (_DEFAULT_PEER, 4200000021, "bgp-keepalive", name + "-plain"),
    }
    for peer_id, (address, asn, liveness, tag_name) in expected.items():
        got = listed[peer_id]
        assert got["RouteServerEndpointId"] == ep_id, f"peer {peer_id} endpoint {got['RouteServerEndpointId']!r} != {ep_id!r}"
        assert got["RouteServerId"] == rs_id, f"peer {peer_id} route server {got['RouteServerId']!r} != {rs_id!r}"
        assert got["VpcId"] == vpc_id, f"peer {peer_id} VPC {got['VpcId']!r} != {vpc_id!r}"
        assert got["SubnetId"] == subnet_id, f"peer {peer_id} subnet {got['SubnetId']!r} != {subnet_id!r}"
        assert got["PeerAddress"] == address, f"peer {peer_id} address {got['PeerAddress']!r} != {address!r}"
        assert got["BgpOptions"]["PeerAsn"] == asn, f"peer {peer_id} PeerAsn {got['BgpOptions']!r}, expected {asn}"
        assert got["BgpOptions"]["PeerLivenessDetection"] == liveness, (
            f"peer {peer_id} liveness {got['BgpOptions']!r}, expected {liveness!r}"
        )
        tag_map = {t["Key"]: t["Value"] for t in got["Tags"]}
        assert tag_map == {"Name": tag_name, "sim2real": CHECK}, f"peer {peer_id} tags {tag_map!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
