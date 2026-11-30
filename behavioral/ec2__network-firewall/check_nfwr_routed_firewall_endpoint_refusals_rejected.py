"""nfwr-routed-firewall-endpoint-refusals-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "nfwr-routed-firewall-endpoint-refusals-rejected"
GROUP = "firewall-path"
SERVICES = ["ec2", "network-firewall"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Around a READY firewall's endpoint, a GatewayId route, a cross-VPC route, DeleteFirewall
    while routed, and deleting the endpoint's subnet are each refused with their exact code and
    no effect; the same-VPC route and DeleteFirewall once unrouted are accepted.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_DeleteFirewall.html
    """
    ec2, nfw = ctx.client("ec2"), ctx.client("network-firewall")
    tag = ctx.unique_name("sim2real-nfwr-refuse-")
    dmz, subs, azs = _two_az_vpc(ctx, ec2, "10.2.0.0/16", tag + "-dmz")
    workload = _vpc(ctx, ec2, "10.1.0.0/16", tag + "-workload")
    wl_rt = _route_table(ctx, ec2, workload, None, tag + "-workload")
    policy = _policy(ctx, nfw, tag + "-pol")
    arn = _firewall(ctx, nfw, tag + "-out", policy, dmz, subs)["Firewall"]["FirewallArn"]
    status = _ready(nfw, arn)
    ep = status["SyncStates"][azs[0]]["Attachment"]["EndpointId"]
    ep_subnet = status["SyncStates"][azs[0]]["Attachment"]["SubnetId"]

    dmz_rt = _route_table(ctx, ec2, dmz, None, tag + "-dmz")
    # The endpoint is a VpcEndpointId target; naming it as a GatewayId is refused as an unknown
    # gateway, and the table is unchanged.
    code, message = _error(lambda: ec2.create_route(
        RouteTableId=dmz_rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=ep))
    assert code == "InvalidGatewayID.NotFound", (
        f"a route naming the endpoint as GatewayId returned {code!r}, expected InvalidGatewayID.NotFound")
    assert message == f"The gateway ID '{ep}' does not exist", (
        f"the GatewayId route to the endpoint was refused with {message!r}")
    assert _routes(ec2, dmz_rt) == [("10.2.0.0/16", "local")], (
        f"the refused GatewayId route left the DMZ table as {_routes(ec2, dmz_rt)!r}")
    assert ec2.create_route(RouteTableId=dmz_rt, DestinationCidrBlock="0.0.0.0/0",
                            VpcEndpointId=ep)["Return"] is True, "positive control: same-VPC route refused"
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_route(
        RouteTableId=dmz_rt, DestinationCidrBlock="0.0.0.0/0"), f"route 0.0.0.0/0 in {dmz_rt}"))

    # The refusal names the endpoint's network interface, spelled with an `interface-` prefix in
    # place of the `eni-` one EC2 reports for it.
    ep_eni = ec2.describe_vpc_endpoints(VpcEndpointIds=[ep])["VpcEndpoints"][0][
        "NetworkInterfaceIds"][0]
    code, message = _error(lambda: ec2.create_route(
        RouteTableId=wl_rt, DestinationCidrBlock="0.0.0.0/0", VpcEndpointId=ep))
    assert code == "InvalidParameterValue", (
        f"a workload-VPC route to the DMZ endpoint returned {code!r}, expected InvalidParameterValue")
    assert message == (f"route table {wl_rt} and interface interface-{ep_eni.split('-', 1)[1]} "
                       f"belong to different networks"), (
        f"the cross-VPC route to the endpoint (interface {ep_eni}) was refused with {message!r}")
    assert _routes(ec2, wl_rt) == [("10.1.0.0/16", "local")], (
        f"the refused route left the workload table as {_routes(ec2, wl_rt)!r}")

    code, message = _error(lambda: nfw.delete_firewall(FirewallArn=arn))
    assert code == "InvalidRequestException", (
        f"deleting a firewall whose endpoint is routed returned {code!r}, expected InvalidRequestException")
    assert message == (f"Unable to fulfill request because the following related VPC endpoint(s) "
                       f"still exist in route table(s): [{ep}]"), (
        f"DeleteFirewall on the routed firewall was refused with {message!r}")
    assert _firewall_status(nfw, arn) == "READY", (
        f"the refused delete left the firewall {_firewall_status(nfw, arn)!r}")

    code, message = _error(lambda: ec2.delete_subnet(SubnetId=ep_subnet))
    assert code == "DependencyViolation", (
        f"deleting the endpoint's subnet returned {code!r}, expected DependencyViolation")
    assert message == f"The subnet '{ep_subnet}' has dependencies and cannot be deleted.", (
        f"DeleteSubnet on the endpoint's subnet was refused with {message!r}")

    ec2.delete_route(RouteTableId=dmz_rt, DestinationCidrBlock="0.0.0.0/0")
    nfw.delete_firewall(FirewallArn=arn)
    final = _poll(lambda: _firewall_status(nfw, arn), lambda s: s == "GONE", interval_s=10.0,
                  description=f"firewall {arn} deleted once unrouted")
    assert final == "GONE", f"positive control: the unrouted firewall reads {final!r}"


# ===== helpers =====
#: A firewall takes about six minutes PROVISIONING -> READY and its endpoints minutes more to
#: release; the tail is unbounded, so every wait is a poll against this deadline.
_NFW_DEADLINE_S = 1500
#: Each teardown wait stays under the suite's 900 s cleanup budget.
_TEARDOWN_S = 780


def _poll(probe, predicate, *, timeout_s=_NFW_DEADLINE_S, interval_s=3.0, description="condition"):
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
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


_RETRYABLE = ("DependencyViolation", "IncorrectState", "InvalidState", "InUse", "Pending",
              "still in use", "still exist in route table")


def _retry_delete(call, what: str, *, budget_s: float = _TEARDOWN_S) -> None:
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
                                         f"firewall policy {arn}", budget_s=_TEARDOWN_S))
    return arn


def _firewall(ctx, nfw, name: str, policy: str, vpc: str, subnets: list[str]) -> dict:
    """create_firewall's response; cleanup deletes and waits until it no longer describes."""
    made = nfw.create_firewall(FirewallName=name, FirewallPolicyArn=policy, VpcId=vpc,
                               SubnetMappings=[{"SubnetId": s} for s in subnets])
    arn = made["Firewall"]["FirewallArn"]
    ctx.on_cleanup(lambda: _drop_firewall(nfw, arn))
    return made


def _drop_firewall(nfw, arn: str) -> None:
    """Delete (unless already deleting), then poll until DescribeFirewall reports it gone."""
    status = _firewall_status(nfw, arn)
    if status == "GONE":
        return
    if status != "DELETING":
        _retry_delete(lambda: nfw.delete_firewall(FirewallArn=arn), f"firewall {arn}",
                      budget_s=_TEARDOWN_S)
    try:
        _poll(lambda: _firewall_status(nfw, arn), lambda s: s == "GONE", timeout_s=_TEARDOWN_S,
              interval_s=2.0, description=f"firewall {arn} deleted")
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
