"""e2e-tgwc-ecs-elasticache-transit-gateway-connectivity-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-tgwc-ecs-elasticache-transit-gateway-connectivity-lifecycle"

#: `e2e` + `lifecycle` is how the check lint recognises this shape; the leading `deploy` makes S6 require
#: the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"
SERVICES = ["ec2", "ecs", "elasticache"]

#: The task ships no pre_invoke/ or post_invoke/ hook and its stack seeds nothing, so four phases.
PHASES = ("deploy", "solve", "cleanup", "destroy")

TEMPLATE = Path(__file__).parent / "deployments" / "tgwc-cache-estate" / "template.json"

#: The memcached cluster dominates both ends: minutes to create, minutes to delete.
_STACK_DEADLINE_S = 1500


class _Trajectory:
    """The SDK operations the scenario issues, in first-use order.

    `ARGV` lists the equivalent `aws` CLI calls and is never executed. `OPS` is graded: run()
    compares the ops actually fired against it.
    """

    OPS = (
        ("ecs", "DescribeServices"),
        ("ec2", "DescribeSubnets"),
        ("ec2", "DescribeRouteTables"),
        ("elasticache", "DescribeCacheClusters"),
        ("elasticache", "DescribeCacheSubnetGroups"),
        ("ec2", "DescribeSecurityGroups"),
        ("ec2", "DescribeTransitGateways"),
        ("ec2", "DescribeTransitGatewayAttachments"),
        ("ec2", "SearchTransitGatewayRoutes"),
    )
    ARGV = (
        "aws ecs describe-services --cluster $ECS_CLUSTER --services $ECS_SERVICE_ARN",
        "aws ec2 describe-subnets --subnet-ids $ECS_SUBNET_FIRST",
        "aws ec2 describe-route-tables --filters Name=association.subnet-id,Values=$ECS_SUBNET_CSV",
        "aws elasticache describe-cache-clusters --cache-cluster-id $CACHE_CLUSTER_ID --show-cache-node-info",
        "aws elasticache describe-cache-subnet-groups --cache-subnet-group-name $CACHE_SUBNET_GROUP",
        "aws ec2 describe-security-groups --group-ids $CACHE_SG",
        "aws ec2 describe-transit-gateways --transit-gateway-ids $TGW_ID",
        "aws ec2 describe-transit-gateway-attachments --filters Name=transit-gateway-id,Values=$TGW_ID",
        "aws ec2 search-transit-gateway-routes --transit-gateway-route-table-id $CACHE_TGW_RT",
    )


@tags("axis:happy-path", "concern:e2e", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A fixed nine-operation, read-only diagnosis against the deployed estate derives the three
    routing/association faults that leave the cache unreachable via the gateway, confirms the rest
    of the estate is healthy, changes nothing, and destroy must release the stack.
    """
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        out = est["outputs"]
        missing = sorted(k for k in _OUTPUT_KEYS if not out.get(k))
        assert missing == [], f"stack outputs lack {missing!r}: {out!r}"
        before = _snapshot(ctx, out)

    with j.phase("solve"):
        answer, fired = _solve(ctx, out["EcsServiceArn"], out["ElastiCacheClusterId"],
                               out["TransitGatewayId"])
        # The call sequence is graded: the diagnosis fires exactly these operations.
        assert fired == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}")
        assert answer["service_name"] == out["EcsServiceName"], f"service {answer['service_name']!r}"
        assert answer["service_status"] == "ACTIVE", f"service status {answer['service_status']!r}"
        # Fault 1: neither ECS table routes the cache CIDR via the gateway.
        assert answer["ecs_rts"] == sorted([out["EcsPrivateRouteTable1Id"],
                                            out["EcsPrivateRouteTable2Id"]]), (
            f"the service's subnets resolved to {answer['ecs_rts']!r}")
        assert answer["ecs_rts_routing_cache_via_tgw"] == [], (
            f"tables already routing 10.137.0.0/24 via the gateway: {answer['ecs_rts_routing_cache_via_tgw']!r}")
        # Fault 2: the cache table is local-only.
        assert answer["cache_rt"] == out["CachePrivateRouteTable1Id"], f"cache table {answer['cache_rt']!r}"
        assert answer["cache_routes"] == [("10.137.0.0/24", "local")], f"cache routes {answer['cache_routes']!r}"
        # Fault 3: the cache TGW table is associated with the cache attachment and empty.
        assert answer["cache_attach"] == out["CacheVpcTgwAttachmentId"], f"{answer['cache_attach']!r}"
        assert answer["cache_tgw_rt"] == out["CacheTgwRouteTableId"], f"{answer['cache_tgw_rt']!r}"
        assert answer["cache_tgw_routes"] == [], f"cache TGW routes {answer['cache_tgw_routes']!r}"
        # What is fine.
        assert answer["tgw_state"] == "available", f"gateway {answer['tgw_state']!r}"
        assert answer["attachments"] == sorted([
            (out["EcsVpcTgwAttachmentId"], out["EcsVpcId"], "available", out["EcsClientTgwRouteTableId"]),
            (out["CacheVpcTgwAttachmentId"], out["CacheVpcId"], "available", out["CacheTgwRouteTableId"]),
        ]), f"attachments {answer['attachments']!r}"
        assert answer["cache_sg"] == out["ElastiCacheSecurityGroupId"], f"cache sg {answer['cache_sg']!r}"
        assert answer["cache_port_open_to_ecs"] is True, f"sg rules {answer['cache_sg_rules']!r}"
        assert answer["cache_status"] == "available", f"cache status {answer['cache_status']!r}"

    with j.phase("cleanup"):
        # The task is read-only, so there is nothing to undo — and that is the graded claim: the
        # estate after the diagnosis is the estate before it, and the service holds no task that
        # would make the delete drain. COSMETIC for destroy; nothing here gates it.
        after = _snapshot(ctx, out)
        assert after == before, f"the read-only trajectory changed the estate: {before!r} -> {after!r}"
        tasks = ctx.client("ecs").list_tasks(cluster=out["EcsClusterName"])["taskArns"]
        assert tasks == [], f"the desiredCount=0 service is running {tasks!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        code, message = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for deleted stack {est['stack']!r} ({code!r})")
        want = f"Stack with id {est['stack']} does not exist"
        assert message == want, f"the refusal should name the stack: expected {want!r}, got {message!r}"
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


_OUTPUT_KEYS = (
    "EcsServiceArn", "EcsServiceName", "EcsClusterName", "ElastiCacheClusterId", "TransitGatewayId",
    "EcsVpcId", "CacheVpcId", "EcsPrivateRouteTable1Id", "EcsPrivateRouteTable2Id",
    "CachePrivateRouteTable1Id", "EcsVpcTgwAttachmentId", "CacheVpcTgwAttachmentId",
    "EcsClientTgwRouteTableId", "CacheTgwRouteTableId", "ElastiCacheSecurityGroupId",
)


def _solve(ctx, service_arn: str, cache_id: str, tgw: str) -> tuple[dict, tuple]:
    """Run the fixed diagnosis; return (the derived answer, the ops fired in first-use order).

    The DERIVATION stays live: every id in the answer is computed from what the APIs return, then
    graded in run() against the stack outputs.
    """
    ec2, ecs, ec = ctx.client("ec2"), ctx.client("ecs"), ctx.client("elasticache")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    a: dict = {}
    cluster = service_arn.split("/")[1]
    op("ecs", "DescribeServices")
    svc = ecs.describe_services(cluster=cluster, services=[service_arn])["services"][0]
    a["service_name"], a["service_status"] = svc["serviceName"], svc["status"]
    subnets = svc["networkConfiguration"]["awsvpcConfiguration"]["subnets"]
    op("ec2", "DescribeSubnets")
    ec2.describe_subnets(SubnetIds=subnets[:1])
    op("ec2", "DescribeRouteTables")
    tables = ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": subnets}])["RouteTables"]
    a["ecs_rts"] = sorted(t["RouteTableId"] for t in tables)
    a["ecs_rts_routing_cache_via_tgw"] = sorted(
        t["RouteTableId"] for t in tables for r in t["Routes"]
        if r.get("DestinationCidrBlock") == "10.137.0.0/24" and r.get("TransitGatewayId") == tgw)

    op("elasticache", "DescribeCacheClusters")
    c = ec.describe_cache_clusters(CacheClusterId=cache_id, ShowCacheNodeInfo=True)["CacheClusters"][0]
    a["cache_status"] = c["CacheClusterStatus"]
    a["cache_sg"] = c["SecurityGroups"][0]["SecurityGroupId"]
    op("elasticache", "DescribeCacheSubnetGroups")
    grp = ec.describe_cache_subnet_groups(CacheSubnetGroupName=c["CacheSubnetGroupName"])[
        "CacheSubnetGroups"][0]
    cache_vpc, cache_sub = grp["VpcId"], grp["Subnets"][0]["SubnetIdentifier"]
    op("ec2", "DescribeRouteTables")
    ct = ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": [cache_sub]}])["RouteTables"][0]
    a["cache_rt"] = ct["RouteTableId"]
    a["cache_routes"] = [(r.get("DestinationCidrBlock"), r.get("GatewayId")) for r in ct["Routes"]]
    op("ec2", "DescribeSecurityGroups")
    perms = ec2.describe_security_groups(GroupIds=[a["cache_sg"]])["SecurityGroups"][0]["IpPermissions"]
    a["cache_sg_rules"] = [(p.get("FromPort"), p.get("ToPort"), p["IpProtocol"],
                            sorted(r["CidrIp"] for r in p.get("IpRanges") or [])) for p in perms]
    a["cache_port_open_to_ecs"] = any(
        f == 11211 and t == 11211 and proto == "tcp" and "10.131.0.0/16" in cidrs
        for f, t, proto, cidrs in a["cache_sg_rules"])

    op("ec2", "DescribeTransitGateways")
    a["tgw_state"] = ec2.describe_transit_gateways(TransitGatewayIds=[tgw])["TransitGateways"][0]["State"]
    op("ec2", "DescribeTransitGatewayAttachments")
    atts = ec2.describe_transit_gateway_attachments(Filters=[
        {"Name": "transit-gateway-id", "Values": [tgw]},
        {"Name": "resource-type", "Values": ["vpc"]}])["TransitGatewayAttachments"]
    a["attachments"] = sorted((x["TransitGatewayAttachmentId"], x["ResourceId"], x["State"],
                               (x.get("Association") or {}).get("TransitGatewayRouteTableId"))
                              for x in atts)
    mine = ec2.describe_transit_gateway_attachments(Filters=[
        {"Name": "transit-gateway-id", "Values": [tgw]},
        {"Name": "resource-id", "Values": [cache_vpc]}])["TransitGatewayAttachments"][0]
    a["cache_attach"] = mine["TransitGatewayAttachmentId"]
    a["cache_tgw_rt"] = mine["Association"]["TransitGatewayRouteTableId"]
    op("ec2", "SearchTransitGatewayRoutes")
    a["cache_tgw_routes"] = ec2.search_transit_gateway_routes(
        TransitGatewayRouteTableId=a["cache_tgw_rt"],
        Filters=[{"Name": "state", "Values": ["active", "blackhole"]}])["Routes"]
    return a, tuple(fired)


def _snapshot(ctx, out: dict) -> dict:
    """The routing and rule state the diagnosis reads, for the read-only comparison."""
    ec2 = ctx.client("ec2")
    rts = [out["EcsPrivateRouteTable1Id"], out["EcsPrivateRouteTable2Id"], out["CachePrivateRouteTable1Id"]]
    vpc_routes = {t["RouteTableId"]: sorted((r.get("DestinationCidrBlock"), r.get("GatewayId"),
                                             r.get("TransitGatewayId")) for r in t["Routes"])
                  for t in ec2.describe_route_tables(RouteTableIds=rts)["RouteTables"]}
    tgw_routes = {}
    for rt in (out["EcsClientTgwRouteTableId"], out["CacheTgwRouteTableId"]):
        # The TGW route index is eventually consistent; the client table must show both routes
        # the template declares before the snapshot is taken.
        want = 2 if rt == out["EcsClientTgwRouteTableId"] else 0
        got = _poll(lambda r=rt: ec2.search_transit_gateway_routes(
            TransitGatewayRouteTableId=r, Filters=[{"Name": "state", "Values": ["active", "blackhole"]}])[
            "Routes"], lambda x, w=want: len(x) == w, timeout_s=300.0, interval_s=5.0,
            description=f"TGW table {rt} holds {want} routes")
        tgw_routes[rt] = sorted((r["DestinationCidrBlock"], r["Type"], r["State"]) for r in got)
    perms = ec2.describe_security_groups(GroupIds=[out["ElastiCacheSecurityGroupId"]])[
        "SecurityGroups"][0]["IpPermissions"]
    return {"vpc": vpc_routes, "tgw": tgw_routes,
            "sg": sorted((p.get("FromPort"), p["IpProtocol"], len(p.get("IpRanges") or [])) for p in perms)}


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check."""

    def __init__(self, phases: tuple[str, ...]) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6) and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-tgwc-e2e-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net below stays a real destroy for S6. Raises if the
        stack does not reach GONE; only the not-found read (_stack_status) means it is gone."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        status = _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                       timeout_s=_STACK_DEADLINE_S, interval_s=15.0, description=f"stack {stack} deleted")
        assert status == "GONE", f"stack {stack} reached {status!r}, not deleted"
        state["deleted"] = 0
        return 0

    ctx.on_cleanup(_delete)  # BEFORE the create
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text(),
                     Tags=[{"Key": "Name", "Value": stack}])
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=15.0, description=f"stack {stack} terminal")
    if status != "CREATE_COMPLETE":
        reasons = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                   for e in cfn.describe_stack_events(StackName=stack)["StackEvents"]
                   if e["ResourceStatus"].endswith("FAILED")][:5]
        raise AssertionError(f"stack {stack} reached {status!r}: {reasons!r}")
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "outputs": outs, "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
