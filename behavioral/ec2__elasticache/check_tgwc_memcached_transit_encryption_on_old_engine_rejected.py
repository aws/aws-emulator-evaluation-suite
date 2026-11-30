"""tgwc-memcached-transit-encryption-on-old-engine-rejected."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "tgwc-memcached-transit-encryption-on-old-engine-rejected"
GROUP = "cache-network-derivation"
SERVICES = ["ec2", "elasticache"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Memcached 1.6.6 is offered, yet a 1.6.6 cluster with transit encryption fails with
    InvalidParameterCombination and its exact message (encryption needs 1.6.12), and no cluster exists."""
    ec2 = ctx.client("ec2")
    ec = ctx.client("elasticache")
    tag = ctx.unique_name("sim2real-tgwc-old-")
    (az1,) = _azs(ec2, 1)
    vpc = _vpc(ctx, ec2, "10.137.0.0/24", tag)
    sub = _subnet(ctx, ec2, vpc, "10.137.0.0/26", az1, tag)
    ec.create_cache_subnet_group(CacheSubnetGroupName=tag, SubnetIds=[sub],
                                 CacheSubnetGroupDescription="SubnetGroup for APP ElastiCache cluster")
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec.delete_cache_subnet_group(CacheSubnetGroupName=tag), f"cache subnet group {tag}"))

    offered = [v["EngineVersion"] for v in ec.describe_cache_engine_versions(
        Engine="memcached", EngineVersion="1.6.6")["CacheEngineVersions"]]
    assert offered == ["1.6.6"], f"memcached 1.6.6 should be an offered version, got {offered!r}"

    # Registered BEFORE the call: should a target accept the pair, the cluster must not leak.
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec.delete_cache_cluster(CacheClusterId=tag),
                                         f"cache cluster {tag}"))
    got = _error(lambda: ec.create_cache_cluster(
        CacheClusterId=tag, Engine="memcached", EngineVersion="1.6.6", CacheNodeType="cache.t3.micro",
        NumCacheNodes=1, CacheSubnetGroupName=tag, TransitEncryptionEnabled=True))
    want = ("InvalidParameterCombination",
            "Encryption features are not supported for engine version 1.6.6. Please use engine "
            "version 1.6.12")
    assert got == want, f"TLS on memcached 1.6.6 answered {got!r}, expected {want!r}"
    absent = _error(lambda: ec.describe_cache_clusters(CacheClusterId=tag))
    want_absent = ("CacheClusterNotFound", f"CacheCluster not found: {tag}")
    assert absent == want_absent, (
        f"the refused cluster should not exist: got {absent!r}, expected {want_absent!r}"
    )


#: TGW, attachment and route-table state machines settle in tens of seconds on real AWS; the tail is
#: unbounded, so every wait is a poll against this deadline, never a sleep.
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


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded; real AWS rejects it. It returned {result!r}")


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


#: Gateway options with both default route tables disabled.
_TGW_OPTIONS = {
    "AmazonSideAsn": 64512,
    "AutoAcceptSharedAttachments": "enable",
    "DefaultRouteTableAssociation": "disable",
    "DefaultRouteTablePropagation": "disable",
    "VpnEcmpSupport": "enable",
    "DnsSupport": "enable",
}


def _tgw(ctx, ec2, tag: str, description: str = "Gateway for VPC to access caches") -> dict:
    """A transit gateway with the options below, polled to `available`."""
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
