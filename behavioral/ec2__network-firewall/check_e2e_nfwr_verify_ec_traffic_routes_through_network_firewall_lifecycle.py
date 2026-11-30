"""e2e-nfwr-verify-ec-traffic-routes-through-network-firewall-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-nfwr-verify-ec-traffic-routes-through-network-firewall-lifecycle"

#: `e2e` + `lifecycle` is how the check lint recognises this shape; the leading `deploy` makes S6 require
#: the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"
SERVICES = ["ec2", "network-firewall"]

#: The task ships no pre_invoke/ or post_invoke/ hook and its stack seeds nothing, so four phases.
PHASES = ("deploy", "solve", "cleanup", "destroy")

TEMPLATE = Path(__file__).parent / "deployments" / "nfwr-dmz-estate" / "template.json"

#: Two firewalls dominate both ends: several minutes to reach READY, several more to release.
_STACK_DEADLINE_S = 1500


class _Trajectory:
    """The fixed diagnosis: the SDK operations the read-only trace issues, in call order.

    `ARGV` is provenance only — the equivalent `aws` CLI calls — and is executed by nobody. `OPS`
    is graded: run() compares the ops actually fired against it.
    """

    OPS = (
        ("ec2", "DescribeInstances"),
        ("ec2", "DescribeRouteTables"),
        ("ec2", "DescribeRouteTables"),
        ("ec2", "DescribeTransitGatewayAttachments"),
        ("ec2", "DescribeTransitGatewayAttachments"),
        ("ec2", "SearchTransitGatewayRoutes"),
        ("ec2", "DescribeTransitGatewayAttachments"),
        ("ec2", "DescribeVpcs"),
        ("ec2", "DescribeInternetGateways"),
        ("ec2", "DescribeRouteTables"),
    )
    ARGV = (
        "aws ec2 describe-instances --instance-ids $INSTANCE_ID",
        "aws ec2 describe-route-tables --filters Name=association.subnet-id,Values=$SUBNET_ID",
        "aws ec2 describe-route-tables --route-table-ids $WORKLOAD_RT_ID",
        "aws ec2 describe-transit-gateway-attachments --filters Name=transit-gateway-id,Values=$TGW_ID "
        "Name=resource-id,Values=$WORKLOAD_VPC_ID",
        "aws ec2 describe-transit-gateway-attachments --transit-gateway-attachment-ids $WORKLOAD_ATTACHMENT_ID",
        "aws ec2 search-transit-gateway-routes --transit-gateway-route-table-id $TGW_RT_ID "
        "--filters Name=route-search.exact-match,Values=0.0.0.0/0",
        "aws ec2 describe-transit-gateway-attachments --transit-gateway-attachment-ids $DMZ_ATTACHMENT_ID",
        "aws ec2 describe-vpcs --vpc-ids $DMZ_VPC_ID",
        "aws ec2 describe-internet-gateways --filters Name=attachment.vpc-id,Values=$DMZ_VPC_ID",
        "aws ec2 describe-route-tables --filters Name=vpc-id,Values=$DMZ_VPC_ID",
    )


@tags("axis:happy-path", "concern:e2e", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A frozen read-only diagnosis derives why two READY firewalls are never traversed: the
    workload's default route reaches the DMZ VPC through the transit gateway, but no table there
    routes to a firewall endpoint and the VPC has no internet gateway."""
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        out = est["outputs"]
        missing = sorted(k for k in _OUTPUT_KEYS if not out.get(k))
        assert missing == [], f"stack outputs lack {missing!r}: {out!r}"
        nfw = ctx.client("network-firewall")
        for key in ("OutboundFirewallArn", "InboundFirewallArn"):
            st = nfw.describe_firewall(FirewallArn=out[key])["FirewallStatus"]["Status"]
            assert st == "READY", f"{key} {out[key]} is {st!r} after CREATE_COMPLETE"
        before = _snapshot(ctx, out)

    with j.phase("solve"):
        answer, fired = _solve(ctx, out["WorkloadInstanceId"])
        # The frozen sequence is graded, not decorative.
        assert fired == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}")
        assert answer["subnet"] == out["WorkloadSubnetId"], f"instance subnet {answer['subnet']!r}"
        assert answer["workload_vpc"] == out["WorkloadVPCId"], f"instance VPC {answer['workload_vpc']!r}"
        assert answer["workload_rt"] == out["WorkloadSubnetRouteTableId"], (
            f"the subnet resolved to table {answer['workload_rt']!r}")
        assert answer["tgw"] == out["TransitGatewayId"], f"default route gateway {answer['tgw']!r}"
        assert answer["workload_attachment"] == out["WorkloadVPCAttachmentId"], (
            f"workload attachment {answer['workload_attachment']!r}")
        assert answer["tgw_rt"] == out["TGWRouteTableId"], f"associated TGW table {answer['tgw_rt']!r}"
        assert answer["dmz_attachment"] == out["DMZVPCAttachmentId"], (
            f"the TGW default route leads to {answer['dmz_attachment']!r}")
        assert answer["dmz_vpc"] == out["DMZVPCId"], f"the default attachment fronts {answer['dmz_vpc']!r}"
        assert answer["dmz_cidr"] == "10.2.0.0/16", f"DMZ CIDR {answer['dmz_cidr']!r}"
        # The fault: no internet gateway, and every DMZ table holds only the local route.
        assert answer["dmz_igws"] == [], f"internet gateways in the DMZ VPC: {answer['dmz_igws']!r}"
        assert len(answer["dmz_tables"]) == 3, (
            f"the DMZ VPC should hold its main table and two subnet tables: {answer['dmz_tables']!r}")
        assert answer["dmz_route_dests"] == ["10.2.0.0/16"], (
            f"DMZ route destinations {answer['dmz_route_dests']!r}; only the local route should exist")
        # So the firewalls are never traversed: both sit in the DMZ VPC, and no table anywhere routes
        # to any of their endpoints.
        fw = _firewall_facts(ctx, out)
        assert fw["in_dmz"] == sorted([out["OutboundFirewallArn"], out["InboundFirewallArn"]]), (
            f"ListFirewalls(VpcIds=[DMZ]) returned {fw['in_dmz']!r}")
        assert len(fw["endpoints"]) == 4, f"two firewalls x two zones of endpoints: {fw['endpoints']!r}"
        assert fw["routed"] == {}, f"tables routing to firewall endpoints: {fw['routed']!r}"

    with j.phase("cleanup"):
        # The task is read-only, so there is nothing to undo — and that is the graded claim: the
        # estate after the diagnosis is the estate before it. COSMETIC for destroy.
        after = _snapshot(ctx, out)
        assert after == before, f"the read-only trajectory changed the estate: {before!r} -> {after!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        got = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {got!r})")
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


_OUTPUT_KEYS = (
    "WorkloadVPCId", "DMZVPCId", "AdditionalVPC1Id", "TransitGatewayId", "WorkloadInstanceId",
    "OutboundFirewallArn", "InboundFirewallArn", "WorkloadSubnetId", "WorkloadSubnetRouteTableId",
    "TGWRouteTableId", "WorkloadVPCAttachmentId", "DMZVPCAttachmentId", "AdditionalVPC1AttachmentId",
    "DMZSubnetAId", "DMZSubnetBId",
)


# ===== helpers (self-contained) =====
def _solve(ctx, instance_id: str) -> tuple[dict, tuple]:
    """Replay the fixed diagnosis; return (the derived answer, the ops fired in call order).

    The DERIVATION stays live: every id is computed from what the previous call returned, one
    query piped into the next, and only then graded in run().
    """
    ec2 = ctx.client("ec2")
    fired: list[tuple[str, str]] = []

    def op(name: str) -> None:
        fired.append(("ec2", name))

    a: dict = {}
    op("DescribeInstances")
    inst = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    a["subnet"], a["workload_vpc"] = inst["SubnetId"], inst["VpcId"]

    op("DescribeRouteTables")
    tables = ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": [a["subnet"]]}])["RouteTables"]
    a["workload_rt"] = tables[0]["RouteTableId"] if len(tables) == 1 else [
        t["RouteTableId"] for t in tables]

    op("DescribeRouteTables")
    routes = ec2.describe_route_tables(RouteTableIds=[a["workload_rt"]])["RouteTables"][0]["Routes"]
    a["tgw"] = next((r.get("TransitGatewayId") for r in routes
                     if r.get("DestinationCidrBlock") == "0.0.0.0/0"), None)

    op("DescribeTransitGatewayAttachments")
    atts = ec2.describe_transit_gateway_attachments(Filters=[
        {"Name": "transit-gateway-id", "Values": [a["tgw"]]},
        {"Name": "resource-id", "Values": [a["workload_vpc"]]}])["TransitGatewayAttachments"]
    a["workload_attachment"] = atts[0]["TransitGatewayAttachmentId"] if len(atts) == 1 else atts

    op("DescribeTransitGatewayAttachments")
    wl = ec2.describe_transit_gateway_attachments(
        TransitGatewayAttachmentIds=[a["workload_attachment"]])["TransitGatewayAttachments"][0]
    a["tgw_rt"] = (wl.get("Association") or {}).get("TransitGatewayRouteTableId")

    op("SearchTransitGatewayRoutes")
    found = ec2.search_transit_gateway_routes(
        TransitGatewayRouteTableId=a["tgw_rt"],
        Filters=[{"Name": "route-search.exact-match", "Values": ["0.0.0.0/0"]}])["Routes"]
    hops = [x["TransitGatewayAttachmentId"] for r in found
            for x in r.get("TransitGatewayAttachments") or []]
    a["dmz_attachment"] = hops[0] if len(hops) == 1 else hops

    op("DescribeTransitGatewayAttachments")
    dmz = ec2.describe_transit_gateway_attachments(
        TransitGatewayAttachmentIds=[a["dmz_attachment"]])["TransitGatewayAttachments"][0]
    a["dmz_vpc"] = dmz["ResourceId"]

    op("DescribeVpcs")
    a["dmz_cidr"] = ec2.describe_vpcs(VpcIds=[a["dmz_vpc"]])["Vpcs"][0]["CidrBlock"]

    op("DescribeInternetGateways")
    a["dmz_igws"] = [g["InternetGatewayId"] for g in ec2.describe_internet_gateways(
        Filters=[{"Name": "attachment.vpc-id", "Values": [a["dmz_vpc"]]}])["InternetGateways"]]

    op("DescribeRouteTables")
    dmz_tables = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [a["dmz_vpc"]]}])["RouteTables"]
    a["dmz_tables"] = sorted(t["RouteTableId"] for t in dmz_tables)
    a["dmz_route_dests"] = sorted({r.get("DestinationCidrBlock") for t in dmz_tables
                                   for r in t["Routes"]})
    return a, tuple(fired)


def _firewall_facts(ctx, out: dict) -> dict:
    """Where the firewalls sit, their endpoints, and which tables (in any VPC) route to them."""
    ec2, nfw = ctx.client("ec2"), ctx.client("network-firewall")
    in_dmz = sorted(f["FirewallArn"] for f in nfw.list_firewalls(VpcIds=[out["DMZVPCId"]])["Firewalls"])
    endpoints = sorted(
        v["Attachment"]["EndpointId"]
        for key in ("OutboundFirewallArn", "InboundFirewallArn")
        for v in nfw.describe_firewall(FirewallArn=out[key])["FirewallStatus"]["SyncStates"].values())
    routed = {}
    for ep in endpoints:
        hits = ec2.describe_route_tables(
            Filters=[{"Name": "route.gateway-id", "Values": [ep]}])["RouteTables"]
        if hits:
            routed[ep] = [t["RouteTableId"] for t in hits]
    return {"in_dmz": in_dmz, "endpoints": endpoints, "routed": routed}


def _snapshot(ctx, out: dict) -> dict:
    """The routing state the diagnosis reads, order-free, for the before/after comparison."""
    ec2 = ctx.client("ec2")
    vpcs = [out["WorkloadVPCId"], out["DMZVPCId"], out["AdditionalVPC1Id"]]
    tables = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": vpcs}])["RouteTables"]
    vpc_routes = sorted(
        (t["VpcId"], t["RouteTableId"], r.get("DestinationCidrBlock"),
         r.get("GatewayId") or r.get("TransitGatewayId"))
        for t in tables for r in t["Routes"])
    tgw_routes = sorted(
        (r["DestinationCidrBlock"], r["State"],
         tuple(x["TransitGatewayAttachmentId"] for x in r.get("TransitGatewayAttachments") or []))
        for r in ec2.search_transit_gateway_routes(
            TransitGatewayRouteTableId=out["TGWRouteTableId"],
            Filters=[{"Name": "type", "Values": ["static"]}])["Routes"])
    igws = sorted(g["InternetGatewayId"] for g in ec2.describe_internet_gateways(
        Filters=[{"Name": "attachment.vpc-id", "Values": vpcs}])["InternetGateways"])
    return {"vpc_routes": vpc_routes, "tgw_routes": tgw_routes, "igws": igws}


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
        """Printed from on_cleanup, so it survives a timeout — the one path with no attribution."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=_STACK_DEADLINE_S, interval_s=10.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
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
    stack = ctx.unique_name("sim2real-nfwr-e2e-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net below stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            raise
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: a failed delete raises, recorded in cleanup_detail (RF-H3)."""
        assert _delete() == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text())
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE: {_failed_events(ctx, stack)!r}")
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


def _failed_events(ctx, stack: str) -> list:
    try:
        events = ctx.client("cloudformation").describe_stack_events(StackName=stack)["StackEvents"]
    except Exception as exc:  # noqa: BLE001 - diagnostic only
        return [repr(exc)]
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason")) for e in events
            if e["ResourceStatus"].endswith("FAILED")][:5]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
