"""tgwc-ecs-service-subnets-resolve-to-route-tables-without-cache-route."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "tgwc-ecs-service-subnets-resolve-to-route-tables-without-cache-route"
GROUP = "ecs-network-derivation"
SERVICES = ["ec2", "ecs"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An awsvpc service's ARN is /<cluster>/<service> and its stored subnets resolve through EC2 to
    one VPC and to their explicit route tables, none of which routes 10.137.0.0/24.
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    tag = ctx.unique_name("sim2real-tgwc-ecs-")
    az1, az2 = _azs(ec2, 2)
    vpc = _vpc(ctx, ec2, "10.131.0.0/16", tag)
    subs = [_subnet(ctx, ec2, vpc, "10.131.0.0/20", az1, tag),
            _subnet(ctx, ec2, vpc, "10.131.16.0/20", az2, tag)]
    rts = [_route_table(ctx, ec2, vpc, s, tag) for s in subs]
    sg = ec2.create_security_group(GroupName=tag, Description="ECS service group", VpcId=vpc)["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_security_group(GroupId=sg), f"sg {sg}"))

    _cluster(ctx, ecs, tag)
    taskdef = _task_def(ctx, ecs, tag)
    _service(ctx, ecs, tag, tag, taskdef, networkConfiguration={"awsvpcConfiguration": {
        "subnets": subs, "securityGroups": [sg], "assignPublicIp": "DISABLED"}})

    got = ecs.describe_services(cluster=tag, services=[tag])
    assert got["failures"] == [] and len(got["services"]) == 1, f"DescribeServices: {got!r}"
    svc = got["services"][0]
    parts = svc["serviceArn"].split("/")
    assert parts[1:] == [tag, tag], f"service ARN {svc['serviceArn']!r} should end /<cluster>/<service>"
    assert (svc["serviceName"], svc["status"], svc["desiredCount"], svc["launchType"],
            svc["platformVersion"]) == (tag, "ACTIVE", 0, "FARGATE", "1.4.0"), f"service reads {svc!r}"
    net = svc["networkConfiguration"]["awsvpcConfiguration"]
    assert sorted(net["subnets"]) == sorted(subs), f"subnets round-trip as {net['subnets']!r}"
    assert (net["securityGroups"], net["assignPublicIp"]) == ([sg], "DISABLED"), f"{net!r}"

    vpcs = {s["VpcId"] for s in ec2.describe_subnets(SubnetIds=net["subnets"])["Subnets"]}
    assert vpcs == {vpc}, f"the service's subnets live in {vpcs!r}, not {vpc!r}"
    tables = ec2.describe_route_tables(Filters=[
        {"Name": "association.subnet-id", "Values": net["subnets"]}])["RouteTables"]
    assert sorted(t["RouteTableId"] for t in tables) == sorted(rts), (
        f"the service's subnets resolve to {[t['RouteTableId'] for t in tables]!r}, not {rts!r}")
    to_cache = [(t["RouteTableId"], r) for t in tables for r in t["Routes"]
                if r.get("DestinationCidrBlock") == "10.137.0.0/24"]
    assert to_cache == [], f"no ECS table should route the cache CIDR yet: {to_cache!r}"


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
    """One teardown call, retried while a dependency drains; a failure that does not drain raises."""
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
    raise RuntimeError(f"could not delete {what}: {last}") from last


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


#: The gateway's options: both default tables disabled.
_TGW_OPTIONS = {
    "AmazonSideAsn": 64512,
    "AutoAcceptSharedAttachments": "enable",
    "DefaultRouteTableAssociation": "disable",
    "DefaultRouteTablePropagation": "disable",
    "VpnEcmpSupport": "enable",
    "DnsSupport": "enable",
}


def _tgw(ctx, ec2, tag: str, description: str = "Gateway for VPC to access caches") -> dict:
    """A transit gateway with these options, polled to `available`."""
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
        _poll(lambda: _attachment_state(ec2, att), lambda s: s in ("deleted", "gone"),
              interval_s=5.0, description=f"attachment {att} deleted")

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


def _task_def(ctx, ecs, family: str) -> str:
    """The scenario's two-container Fargate definition; logging omitted so no execution role is needed."""
    arn = ecs.register_task_definition(
        family=family, requiresCompatibilities=["FARGATE"], networkMode="awsvpc",
        cpu="2048", memory="4096", ephemeralStorage={"sizeInGiB": 21},
        containerDefinitions=[
            {"name": "Application", "image": "public.ecr.aws/nginx/nginx:1.30", "cpu": 0,
             "essential": True},
            {"name": "FireLensContainer", "cpu": 512, "memory": 512, "essential": True,
             "image": "public.ecr.aws/aws-observability/aws-for-fluent-bit:2.31.12"},
        ])["taskDefinition"]["taskDefinitionArn"]

    def _drop() -> None:
        _retry_delete(lambda: ecs.deregister_task_definition(taskDefinition=arn), f"taskdef {arn}")
        _retry_delete(lambda: ecs.delete_task_definitions(taskDefinitions=[arn]), f"taskdef {arn}")

    ctx.on_cleanup(_drop)
    return arn


def _cluster(ctx, ecs, name: str) -> str:
    arn = ecs.create_cluster(clusterName=name, capacityProviders=["FARGATE", "FARGATE_SPOT"],
                             tags=[{"key": "sim2real", "value": "true"}])[
        "cluster"]["clusterArn"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ecs.delete_cluster(cluster=name), f"cluster {name}"))
    return arn


def _service(ctx, ecs, cluster: str, name: str, taskdef: str, **extra) -> dict:
    svc = ecs.create_service(cluster=cluster, serviceName=name, taskDefinition=taskdef,
                             desiredCount=0, launchType="FARGATE", platformVersion="1.4.0",
                             **extra)["service"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ecs.delete_service(cluster=cluster, service=name, force=True), f"service {name}"))
    return svc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
