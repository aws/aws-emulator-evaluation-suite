"""describe-route-server-peers-pages-join-to-unpaged-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-route-server-peers-pages-join-to-unpaged-list"
GROUP = "pagination"
SERVICES = ["ec2"]

# MaxResults has a model minimum of 5, so six peers force at least two pages.
_PAGE = 5
_PEERS = 6
_NET = "10.83.0.0/16"
_SUBNET = "10.83.9.0/24"


def _labels(kind, label):
    tag_list = [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]
    return [{"ResourceType": kind, "Tags": tag_list}]


def _until(probe, accept, label, limit_s=300.0):
    """Probe until ``accept`` holds; fail quoting the final probe if ``limit_s`` passes first."""
    stop = time.monotonic() + limit_s
    while True:
        seen = probe()
        if accept(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"waited {limit_s}s for {label}; final probe {seen!r}")
        time.sleep(2)


def _gone_ok(action, gone_code):
    """Run a delete; only the resource's own not-found answer counts as already done."""
    try:
        action()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != gone_code:
            raise


def _free_network(action):
    """Delete a subnet or VPC, waiting with backoff while a deleting endpoint still holds it."""
    pause = 2.0
    attempts = 0
    while True:
        attempts += 1
        try:
            action()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or attempts >= 10:
                raise
        time.sleep(pause)
        pause = min(60.0, pause * 2)


def _peer_states(ec2, ids):
    found = ec2.describe_route_server_peers(RouteServerPeerIds=list(ids))["RouteServerPeers"]
    return {p["RouteServerPeerId"]: p["State"] for p in found}


def _drop_peer(ec2, pid):
    _gone_ok(lambda: ec2.delete_route_server_peer(RouteServerPeerId=pid), "InvalidRouteServerPeerId.NotFound")
    _until(lambda: _peer_states(ec2, [pid]), lambda s: s.get(pid, "deleted") == "deleted", f"peer {pid} deleted")


def _drop_endpoint(ec2, eid):
    def state():
        rows = ec2.describe_route_server_endpoints(RouteServerEndpointIds=[eid])["RouteServerEndpoints"]
        return rows[0]["State"] if rows else "deleted"

    _gone_ok(
        lambda: ec2.delete_route_server_endpoint(RouteServerEndpointId=eid), "InvalidRouteServerEndpointId.NotFound"
    )
    _until(state, lambda s: s == "deleted", f"endpoint {eid} deleted")


def _vpc_links(ec2, rsid):
    try:
        rows = ec2.get_route_server_associations(RouteServerId=rsid)["RouteServerAssociations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidRouteServerId.NotAssociated":
            raise
        return {}
    return {r["VpcId"]: r["State"] for r in rows}


def _unlink(ec2, rsid, vpc):
    _gone_ok(lambda: ec2.disassociate_route_server(RouteServerId=rsid, VpcId=vpc), "InvalidRouteServerId.NotAssociated")
    _until(lambda: _vpc_links(ec2, rsid), lambda links: vpc not in links, "route server disassociated")


def _drop_route_server(ec2, rsid):
    def state():
        rows = ec2.describe_route_servers(RouteServerIds=[rsid])["RouteServers"]
        return rows[0]["State"] if rows else "deleted"

    _gone_ok(lambda: ec2.delete_route_server(RouteServerId=rsid), "InvalidRouteServerId.NotFound")
    _until(state, lambda s: s == "deleted", f"route server {rsid} deleted")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeRouteServerPeers paged at MaxResults 5 returns pages of at most 5 whose concatenation
    holds every peer the unpaged call returns, each exactly once, ending with no NextToken.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-rspage-")
    az = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert az, "no Availability Zone in the region is available"

    vpc = ec2.create_vpc(CidrBlock=_NET, TagSpecifications=_labels("vpc", label))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _free_network(lambda: ec2.delete_vpc(VpcId=vpc)))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned VpcId {vpc!r}, not a vpc- id"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock=_SUBNET, AvailabilityZone=az[-1], TagSpecifications=_labels("subnet", label)
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _free_network(lambda: ec2.delete_subnet(SubnetId=subnet)))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"CreateSubnet returned SubnetId {subnet!r}, not a subnet- id"

    rsid = ec2.create_route_server(AmazonSideAsn=64600, TagSpecifications=_labels("route-server", label))[
        "RouteServer"
    ]["RouteServerId"]
    ctx.on_cleanup(lambda: _drop_route_server(ec2, rsid))
    assert re.fullmatch(r"rs-[0-9a-f]+", rsid), f"CreateRouteServer returned id {rsid!r}, not an rs- id"
    _until(
        lambda: ec2.describe_route_servers(RouteServerIds=[rsid])["RouteServers"][0]["State"],
        lambda s: s == "available",
        "route server available",
    )
    ec2.associate_route_server(RouteServerId=rsid, VpcId=vpc)
    ctx.on_cleanup(lambda: _unlink(ec2, rsid, vpc))
    _until(lambda: _vpc_links(ec2, rsid), lambda links: links.get(vpc) == "associated", "route server associated")

    eid = ec2.create_route_server_endpoint(
        RouteServerId=rsid, SubnetId=subnet, TagSpecifications=_labels("route-server-endpoint", label)
    )["RouteServerEndpoint"]["RouteServerEndpointId"]
    ctx.on_cleanup(lambda: _drop_endpoint(ec2, eid))
    assert re.fullmatch(r"rse-[0-9a-f]+", eid), f"CreateRouteServerEndpoint returned id {eid!r}, not an rse- id"
    _until(
        lambda: ec2.describe_route_server_endpoints(RouteServerEndpointIds=[eid])["RouteServerEndpoints"][0]["State"],
        lambda s: s == "available",
        "endpoint available",
    )

    own = []
    for n in range(_PEERS):
        pid = ec2.create_route_server_peer(
            RouteServerEndpointId=eid,
            PeerAddress=f"10.83.9.{40 + n}",
            BgpOptions={"PeerAsn": 65100 + n},
            TagSpecifications=_labels("route-server-peer", f"{label}-{n}"),
        )["RouteServerPeer"]["RouteServerPeerId"]
        ctx.on_cleanup(lambda p=pid: _drop_peer(ec2, p))
        assert re.fullmatch(r"rsp-[0-9a-f]+", pid), f"CreateRouteServerPeer returned id {pid!r}, not an rsp- id"
        own.append(pid)
    assert len(set(own)) == _PEERS, f"{_PEERS} peer creates returned {len(set(own))} distinct ids"
    _until(
        lambda: _peer_states(ec2, own),
        lambda s: len(s) == _PEERS and set(s.values()) == {"available"},
        "all peers available",
    )

    pages = []
    token = None
    while True:
        kwargs = {"MaxResults": _PAGE}
        if token:
            kwargs["NextToken"] = token
        answer = ec2.describe_route_server_peers(**kwargs)
        pages.append([p["RouteServerPeerId"] for p in answer["RouteServerPeers"]])
        token = answer.get("NextToken")
        if not token:
            break
        assert len(pages) <= 50, f"paging did not end after {len(pages)} pages"

    sizes = [len(p) for p in pages]
    assert len(pages) >= 2, f"{_PEERS} own peers at MaxResults {_PAGE} came back in {len(pages)} page(s)"
    assert max(sizes) <= _PAGE, f"a page held more than {_PAGE} peers: sizes {sizes!r}"
    joined = [pid for page in pages for pid in page]
    repeats = sorted({pid for pid in joined if joined.count(pid) > 1})
    assert repeats == [], f"peers listed on more than one page or twice: {repeats!r}"

    unpaged = [p["RouteServerPeerId"] for p in ec2.describe_route_server_peers()["RouteServerPeers"]]
    assert sorted(set(own) - set(joined)) == [], f"own peers missing from the pages: {sorted(set(own) - set(joined))!r}"
    assert sorted(set(own) - set(unpaged)) == [], f"own peers missing unpaged: {sorted(set(own) - set(unpaged))!r}"
    own_paged = [pid for pid in joined if pid in own]
    own_unpaged = [pid for pid in unpaged if pid in own]
    assert sorted(own_paged) == sorted(own_unpaged) == sorted(own), (
        f"own peers paged {sorted(own_paged)!r} vs unpaged {sorted(own_unpaged)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
