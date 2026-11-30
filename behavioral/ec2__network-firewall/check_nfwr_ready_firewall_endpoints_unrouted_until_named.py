"""nfwr-ready-firewall-endpoints-unrouted-until-named."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "nfwr-ready-firewall-endpoints-unrouted-until-named"
GROUP = "firewall-path"
SERVICES = ["ec2", "network-firewall"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A READY firewall's per-zone endpoints are GatewayLoadBalancer endpoints in EC2 that no route
    targets; once a table routes 0.0.0.0/0 to one, route.gateway-id finds exactly that table
    within a bounded wait.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/developerguide/vpc-config.html
    """
    ec2, nfw = ctx.client("ec2"), ctx.client("network-firewall")
    tag = ctx.unique_name("sim2real-nfwr-ep-")
    dmz, subs, azs = _two_az_vpc(ctx, ec2, "10.2.0.0/16", tag + "-dmz")
    policy = _policy(ctx, nfw, tag + "-pol")
    arn = _firewall(ctx, nfw, tag + "-out", policy, dmz, subs)["Firewall"]["FirewallArn"]
    status = _ready(nfw, arn)

    sync = status["SyncStates"]
    assert sorted(sync) == sorted(azs), f"SyncStates is keyed {sorted(sync)!r}, mapped zones {azs!r}"
    by_zone = {az: v["Attachment"] for az, v in sync.items()}
    zone_of = {s["SubnetId"]: s["AvailabilityZone"]
               for s in ec2.describe_subnets(SubnetIds=subs)["Subnets"]}
    for az, att in by_zone.items():
        assert zone_of.get(att["SubnetId"]) == az, (
            f"zone {az}'s endpoint sits in {att['SubnetId']!r}, which is in {zone_of.get(att['SubnetId'])!r}")
    endpoints = sorted(att["EndpointId"] for att in by_zone.values())
    assert len(set(endpoints)) == 2 and all(e.startswith("vpce-") for e in endpoints), (
        f"expected two distinct vpce- endpoints, got {endpoints!r}")

    seen = ec2.describe_vpc_endpoints(VpcEndpointIds=endpoints)["VpcEndpoints"]
    shape = sorted((e["VpcEndpointId"], e["VpcEndpointType"], e["VpcId"], e["State"]) for e in seen)
    assert shape == [(e, "GatewayLoadBalancer", dmz, "available") for e in endpoints], (
        f"EC2 describes the firewall endpoints as {shape!r}")

    for ep in endpoints:
        routed = ec2.describe_route_tables(
            Filters=[{"Name": "route.gateway-id", "Values": [ep]}])["RouteTables"]
        assert routed == [], (
            f"no table routes to {ep} yet, but route.gateway-id returned "
            f"{[t['RouteTableId'] for t in routed]!r}")

    rt = _route_table(ctx, ec2, dmz, None, tag + "-ingress")
    # The route is CREATED with VpcEndpointId and READS BACK with the endpoint as GatewayId.
    assert ec2.create_route(RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0",
                            VpcEndpointId=endpoints[0])["Return"] is True, (
        f"{rt} refused a route to {endpoints[0]}")
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_route(
        RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0"), f"route 0.0.0.0/0 in {rt}"))
    # EC2 reads are eventually consistent, so the new route reaches the filter index within a poll.
    named = _poll(lambda: [t["RouteTableId"] for t in ec2.describe_route_tables(
        Filters=[{"Name": "route.gateway-id", "Values": [endpoints[0]]}])["RouteTables"]],
        bool, timeout_s=60.0, budget_s=_budget_s(ctx, 60.0), interval_s=3.0,
        description=f"route.gateway-id={endpoints[0]} to match a table")
    assert _routes(ec2, rt) == [("0.0.0.0/0", endpoints[0]), ("10.2.0.0/16", "local")], (
        f"the table routes {_routes(ec2, rt)!r} after naming {endpoints[0]}")
    assert named == [rt], f"route.gateway-id={endpoints[0]} returned {named!r}, expected [{rt!r}]"
    other = ec2.describe_route_tables(
        Filters=[{"Name": "route.gateway-id", "Values": [endpoints[1]]}])["RouteTables"]
    assert other == [], f"the unrouted endpoint {endpoints[1]} matched {other!r}"


#: A firewall takes about six minutes PROVISIONING -> READY and its endpoints minutes more to
#: release; the tail is unbounded, so every wait is a poll against this deadline.
_NFW_DEADLINE_S = 1500
#: A teardown wait stays inside the suite's 900 s cleanup budget.
_NFW_CLEANUP_S = 850


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(probe, predicate, *, timeout_s=_NFW_DEADLINE_S, interval_s=3.0, description="condition",
          budget_s=None):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout).
    A stop forced by the runner's budget, short of timeout_s, is no verdict."""
    start = time.monotonic()
    deadline = start + (timeout_s if budget_s is None else min(timeout_s, budget_s))
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    if budget_s is not None and budget_s < timeout_s:
        raise TimeoutError(
            f"the check's time budget ran out after {time.monotonic() - start:.1f}s, before the "
            f"{timeout_s}s wait for {description} ended (last={last!r}); not graded"
        )
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


_RETRYABLE = ("DependencyViolation", "IncorrectState", "InvalidState", "InUse", "Pending",
              "still in use", "still exist in route table")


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
            if "NotFound" in text or "does not exist" in text or "ResourceNotFound" in text:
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


def _routes(ec2, rt: str) -> list[tuple]:
    """(destination, target) per route, order-free; the target is whichever *Id key is set."""
    out = []
    for r in ec2.describe_route_tables(RouteTableIds=[rt])["RouteTables"][0]["Routes"]:
        target = next((r[k] for k in ("GatewayId", "TransitGatewayId", "NatGatewayId",
                                      "NetworkInterfaceId", "VpcPeeringConnectionId") if r.get(k)),
                      None)
        out.append((r.get("DestinationCidrBlock"), target))
    return sorted(out)


#: No rule groups; both stateless defaults forward to the stateful engine.
_POLICY = {
    "StatelessDefaultActions": ["aws:forward_to_sfe"],
    "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
}


def _policy(ctx, nfw, name: str) -> str:
    """A firewall policy; its cleanup retries while a firewall still references it."""
    arn = nfw.create_firewall_policy(FirewallPolicyName=name, FirewallPolicy=dict(_POLICY))[
        "FirewallPolicyResponse"]["FirewallPolicyArn"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: nfw.delete_firewall_policy(FirewallPolicyArn=arn),
                                         f"firewall policy {arn}", budget_s=_NFW_CLEANUP_S))
    return arn


def _firewall(ctx, nfw, name: str, policy: str, vpc: str, subnets: list[str]) -> dict:
    """create_firewall's response; cleanup deletes and waits until it no longer describes."""
    made = nfw.create_firewall(FirewallName=name, FirewallPolicyArn=policy, VpcId=vpc,
                               SubnetMappings=[{"SubnetId": s} for s in subnets])
    arn = made["Firewall"]["FirewallArn"]
    ctx.on_cleanup(lambda: _drop_firewall(nfw, arn))
    return made


def _drop_firewall(nfw, arn: str) -> None:
    """Delete (unless already deleting), then poll until DescribeFirewall raises not-found."""
    status = _firewall_status(nfw, arn)
    if status == "GONE":
        return
    if status != "DELETING":
        _retry_delete(lambda: nfw.delete_firewall(FirewallArn=arn), f"firewall {arn}",
                      budget_s=_NFW_CLEANUP_S)
    try:
        _poll(lambda: _firewall_status(nfw, arn), lambda s: s == "GONE", timeout_s=_NFW_CLEANUP_S,
              interval_s=10.0, description=f"firewall {arn} deleted")
    except AssertionError as exc:
        raise RuntimeError(f"{exc}") from exc


def _firewall_status(nfw, arn: str) -> str:
    from botocore.exceptions import ClientError

    try:
        return nfw.describe_firewall(FirewallArn=arn)["FirewallStatus"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _ready(nfw, arn: str) -> dict:
    """Poll to READY with every per-AZ attachment READY; return the FirewallStatus."""
    def _st():
        return nfw.describe_firewall(FirewallArn=arn)["FirewallStatus"]
    return _poll(_st, lambda st: st["Status"] == "READY" and st.get("SyncStates") and all(
        (v.get("Attachment") or {}).get("Status") == "READY" for v in st["SyncStates"].values()),
        interval_s=10.0, description=f"firewall {arn} READY")


def _two_az_vpc(ctx, ec2, cidr16: str, tag: str) -> tuple[str, list[str], list[str]]:
    """A VPC with one /24 in each of two zones."""
    azs = _azs(ec2, 2)
    base = cidr16.split(".")
    vpc = _vpc(ctx, ec2, cidr16, tag)
    subs = [_subnet(ctx, ec2, vpc, f"{base[0]}.{base[1]}.{i}.0/24", az, tag)
            for i, az in enumerate(azs)]
    return vpc, subs, azs


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
