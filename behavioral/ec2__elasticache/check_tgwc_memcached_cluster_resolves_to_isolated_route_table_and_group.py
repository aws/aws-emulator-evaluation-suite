"""tgwc-memcached-cluster-resolves-to-isolated-route-table-and-group."""

from __future__ import annotations

import ipaddress
import sys
import time

from behavioral_harness import tags

CHECK = "tgwc-memcached-cluster-resolves-to-isolated-route-table-and-group"
GROUP = "cache-network-derivation"
SERVICES = ["ec2", "elasticache"]

#: A memcached cluster reaches `available` in minutes and leaves in minutes; both are polled.
_CACHE_DEADLINE_S = 1200


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A TLS memcached cluster reports its requested settings, and its subnet group resolves to the
    VPC, subnet and local-only route table; the node's requester-managed ENI sits in that subnet,
    carries the security group and takes an address from the subnet's CIDR."""
    ec2 = ctx.client("ec2")
    ec = ctx.client("elasticache")
    tag = ctx.unique_name("sim2real-tgwc-mc-")
    (az1,) = _azs(ec2, 1)
    vpc = _vpc(ctx, ec2, "10.137.0.0/24", tag)
    sub = _subnet(ctx, ec2, vpc, "10.137.0.0/26", az1, tag)
    rt = _route_table(ctx, ec2, vpc, sub, tag)
    sg = ec2.create_security_group(GroupName=tag, Description="SecurityGroup for ElastiCache",
                                   VpcId=vpc)["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_security_group(GroupId=sg), f"sg {sg}"))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 11211, "ToPort": 11211,
        "IpRanges": [{"CidrIp": "10.131.0.0/16"}, {"CidrIp": "10.137.0.0/24"}]}])
    ec.create_cache_subnet_group(CacheSubnetGroupName=tag, SubnetIds=[sub],
                                 CacheSubnetGroupDescription="SubnetGroup for APP ElastiCache cluster")
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec.delete_cache_subnet_group(CacheSubnetGroupName=tag), f"cache subnet group {tag}"))

    ec.create_cache_cluster(
        CacheClusterId=tag, Engine="memcached", EngineVersion="1.6.12", CacheNodeType="cache.t3.micro",
        NumCacheNodes=1, CacheSubnetGroupName=tag, SecurityGroupIds=[sg],
        PreferredMaintenanceWindow="sun:05:00-sun:06:00", TransitEncryptionEnabled=True)
    ctx.on_cleanup(lambda: _drop_cache(ec, tag))
    c = _poll(lambda: ec.describe_cache_clusters(CacheClusterId=tag, ShowCacheNodeInfo=True)[
        "CacheClusters"][0], lambda c: c["CacheClusterStatus"] in ("available", "create-failed"),
        timeout_s=_CACHE_DEADLINE_S, interval_s=15.0, description=f"cache cluster {tag} settles")
    assert c["CacheClusterStatus"] == "available", f"cluster settled as {c['CacheClusterStatus']!r}"

    assert (c["Engine"], c["EngineVersion"], c["CacheNodeType"], c["NumCacheNodes"]) == (
        "memcached", "1.6.12", "cache.t3.micro", 1), f"cluster reads {c!r}"
    assert c["TransitEncryptionEnabled"] is True, f"TransitEncryptionEnabled {c.get('TransitEncryptionEnabled')!r}"
    assert c["PreferredMaintenanceWindow"] == "sun:05:00-sun:06:00", f"{c['PreferredMaintenanceWindow']!r}"
    assert c["CacheSubnetGroupName"] == tag, f"subnet group {c['CacheSubnetGroupName']!r}"
    assert [(g["SecurityGroupId"], g["Status"]) for g in c["SecurityGroups"]] == [(sg, "active")], (
        f"security groups {c['SecurityGroups']!r}")
    assert isinstance(c["ConfigurationEndpoint"]["Port"], int) and c["ConfigurationEndpoint"]["Port"] > 0, (
        f"config endpoint {c['ConfigurationEndpoint']!r}")
    nodes = c["CacheNodes"]
    assert len(nodes) == 1 and nodes[0]["Endpoint"]["Port"] == c["ConfigurationEndpoint"]["Port"], f"nodes {nodes!r}"
    assert nodes[0]["CustomerAvailabilityZone"] == az1, f"node zone {nodes[0]!r}, subnet zone {az1!r}"

    grp = ec.describe_cache_subnet_groups(CacheSubnetGroupName=tag)["CacheSubnetGroups"][0]
    assert grp["VpcId"] == vpc, f"the subnet group derives VpcId {grp['VpcId']!r}"
    assert [s["SubnetIdentifier"] for s in grp["Subnets"]] == [sub], f"{grp['Subnets']!r}"
    tables = ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": [sub]}])["RouteTables"]
    assert [t["RouteTableId"] for t in tables] == [rt], f"the cache subnet resolves to {tables!r}"
    routes = [(r.get("DestinationCidrBlock"), r.get("GatewayId")) for r in tables[0]["Routes"]]
    assert routes == [("10.137.0.0/24", "local")], f"the isolated table should be local-only: {routes!r}"

    enis = ec2.describe_network_interfaces(Filters=[{"Name": "subnet-id", "Values": [sub]},
                                                    {"Name": "group-id", "Values": [sg]}])[
        "NetworkInterfaces"]
    assert len(enis) == 1, f"one cache node should own one ENI in {sub}, found {enis!r}"
    ip = ipaddress.ip_address(enis[0]["PrivateIpAddress"])
    assert ip in ipaddress.ip_network("10.137.0.0/26"), f"node ENI address {ip} is outside its subnet"
    assert enis[0]["RequesterManaged"] is True, f"the cache ENI should be requester-managed: {enis[0]!r}"


def _drop_cache(ec, cid: str) -> None:
    """Delete and WAIT: the subnet group and security group cannot go while the node holds them."""
    _retry_delete(lambda: ec.delete_cache_cluster(CacheClusterId=cid), f"cache cluster {cid}")

    def _state() -> str:
        try:
            return ec.describe_cache_clusters(CacheClusterId=cid)["CacheClusters"][0][
                "CacheClusterStatus"]
        except Exception as exc:  # noqa: BLE001 - re-raised unless the cluster is gone
            if "NotFound" in str(getattr(exc, "response", {}).get("Error", {}).get("Code", "")):
                return "gone"
            raise

    try:
        _poll(_state, lambda s: s == "gone", timeout_s=_CACHE_DEADLINE_S, interval_s=2.0,
              description=f"cache cluster {cid} deleted")
    except AssertionError as exc:
        raise RuntimeError(f"{exc}") from exc


# ===== helpers =====
#: TGW, attachment and route-table state machines settle in tens of seconds; the tail is unbounded,
#: so every wait is a poll against this deadline.
_TGW_DEADLINE_S = 600


def _poll(probe, predicate, *, timeout_s=_TGW_DEADLINE_S, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


_RETRYABLE = ("DependencyViolation", "IncorrectState", "InvalidState", "InUse", "Pending",
              "ClusterContainsServices", "ClusterContainsTasks", "UpdateInProgress")


def _retry_delete(call, what: str, *, budget_s: float = 900.0) -> None:
    """One teardown call, retried while a dependency drains; a final failure raises."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        try:
            call()
            return
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            last = exc
            text = f"{type(exc).__name__} {exc}"
            if "NotFound" in text or "does not exist" in text or "was deleted" in text:
                return
            if not any(t in text for t in _RETRYABLE):
                break
            time.sleep(5)
    raise RuntimeError(f"could not delete {what}: {last}")


def _azs(ec2, n: int) -> list[str]:
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]]
    assert len(zones) >= n, f"region has {len(zones)} available zones {zones!r}; need {n}"
    return sorted(zones)[:n]


def _name(tag: str, rtype: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": [{"Key": "Name", "Value": tag}]}]


def _vpc(ctx, ec2, cidr: str, tag: str) -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_name(tag, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> str:
    sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_name(tag, "subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_subnet(SubnetId=sid), f"subnet {sid}"))
    return sid


def _route_table(ctx, ec2, vpc: str, subnet: str | None, tag: str) -> str:
    """A custom route table, explicitly associated with `subnet` when one is given."""
    rt = ec2.create_route_table(VpcId=vpc, TagSpecifications=_name(tag, "route-table"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_route_table(RouteTableId=rt),
                                         f"route table {rt}"))
    if subnet:
        assoc = ec2.associate_route_table(RouteTableId=rt, SubnetId=subnet)["AssociationId"]
        ctx.on_cleanup(lambda: _retry_delete(
            lambda: ec2.disassociate_route_table(AssociationId=assoc), f"association {assoc}"))
    return rt


#: Transit gateway options with both default route tables disabled.
_TGW_OPTIONS = {
    "AmazonSideAsn": 64512,
    "AutoAcceptSharedAttachments": "enable",
    "DefaultRouteTableAssociation": "disable",
    "DefaultRouteTablePropagation": "disable",
    "VpnEcmpSupport": "enable",
    "DnsSupport": "enable",
}


def _tgw(ctx, ec2, tag: str, description: str = "Gateway for VPC to access caches") -> dict:
    """A transit gateway with _TGW_OPTIONS, polled to `available`."""
    made = ec2.create_transit_gateway(Description=description, Options=dict(_TGW_OPTIONS),
                                      TagSpecifications=_name(tag, "transit-gateway"))
    tgw = made["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_transit_gateway(TransitGatewayId=tgw),
                                         f"transit gateway {tgw}"))
    _poll(lambda: ec2.describe_transit_gateways(TransitGatewayIds=[tgw])["TransitGateways"][0]["State"],
          lambda s: s == "available", description=f"transit gateway {tgw} available")
    return made["TransitGateway"]


def _tgw_rt(ctx, ec2, tgw: str, tag: str) -> str:
    rt = ec2.create_transit_gateway_route_table(
        TransitGatewayId=tgw, TagSpecifications=_name(tag, "transit-gateway-route-table"))[
        "TransitGatewayRouteTable"]["TransitGatewayRouteTableId"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec2.delete_transit_gateway_route_table(TransitGatewayRouteTableId=rt),
        f"tgw route table {rt}"))
    _poll(lambda: ec2.describe_transit_gateway_route_tables(TransitGatewayRouteTableIds=[rt])[
        "TransitGatewayRouteTables"][0]["State"], lambda s: s == "available",
        description=f"tgw route table {rt} available")
    return rt


def _attach(ctx, ec2, tgw: str, vpc: str, subnets: list[str], tag: str) -> str:
    """A VPC attachment polled to `available`; its cleanup waits for `deleted` so the subnets free."""
    att = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw, VpcId=vpc, SubnetIds=subnets,
        TagSpecifications=_name(tag, "transit-gateway-attachment"))[
        "TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]

    def _drop() -> None:
        _retry_delete(lambda: ec2.delete_transit_gateway_vpc_attachment(
            TransitGatewayAttachmentId=att), f"tgw attachment {att}")
        try:
            _poll(lambda: _attachment_state(ec2, att), lambda s: s in ("deleted", "gone"),
                  interval_s=5.0, description=f"attachment {att} deleted")
        except AssertionError as exc:
            raise RuntimeError(f"{exc}") from exc

    ctx.on_cleanup(_drop)
    _poll(lambda: _attachment_state(ec2, att), lambda s: s == "available",
          description=f"attachment {att} available")
    return att


def _attachment_state(ec2, att: str) -> str:
    got = ec2.describe_transit_gateway_attachments(TransitGatewayAttachmentIds=[att])[
        "TransitGatewayAttachments"]
    return got[0]["State"] if got else "gone"


def _search(ec2, rt: str, states=("active", "blackhole")) -> list[dict]:
    return ec2.search_transit_gateway_routes(
        TransitGatewayRouteTableId=rt, Filters=[{"Name": "state", "Values": list(states)}])["Routes"]


def _route_summary(routes: list[dict]) -> set[tuple]:
    """(cidr, type, state, attachment-or-None) per TGW route, order-free."""
    out = set()
    for r in routes:
        atts = [a["TransitGatewayAttachmentId"] for a in r.get("TransitGatewayAttachments") or []]
        out.add((r["DestinationCidrBlock"], r["Type"], r["State"], atts[0] if atts else None))
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
