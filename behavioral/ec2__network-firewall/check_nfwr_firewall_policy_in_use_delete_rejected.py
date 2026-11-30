"""nfwr-firewall-policy-in-use-delete-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "nfwr-firewall-policy-in-use-delete-rejected"
GROUP = "firewall-placement"
SERVICES = ["ec2", "network-firewall"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteFirewallPolicy on a policy a firewall still references is rejected with
    InvalidOperationException, the policy stays ACTIVE, and a second, unused policy with
    the same document deletes cleanly (positive control)."""
    # One teardown deadline per run, started by the first teardown that runs.
    teardown_deadline: dict = {}
    ec2 = ctx.client("ec2")
    nfw = ctx.client("network-firewall")
    tag = ctx.unique_name("sim2real-nfwr-inuse-")
    (az,) = _azs(ec2, 1)
    dmz = _vpc(ctx, ec2, "10.2.0.0/16", tag + "-dmz", teardown_deadline)
    sub = _subnet(ctx, ec2, dmz, "10.2.0.0/24", az, tag + "-dmz", teardown_deadline)
    used = _policy(ctx, nfw, tag + "-used", teardown_deadline)
    spare = _policy(ctx, nfw, tag + "-spare", teardown_deadline)
    _firewall(ctx, nfw, tag + "-out", used, dmz, [sub], teardown_deadline)

    got = _error(lambda: nfw.delete_firewall_policy(FirewallPolicyArn=used))
    expected = ("InvalidOperationException", "Unable to delete the object because it is still in use")
    assert got == expected, f"deleting an in-use policy returned {got!r}, expected {expected!r}"
    kept = nfw.describe_firewall_policy(FirewallPolicyArn=used)
    assert kept["FirewallPolicyResponse"]["FirewallPolicyStatus"] == "ACTIVE", (
        f"the refused delete left the policy {kept['FirewallPolicyResponse']['FirewallPolicyStatus']!r}")
    assert kept["FirewallPolicy"] == _POLICY, f"the policy document now reads {kept['FirewallPolicy']!r}"

    nfw.delete_firewall_policy(FirewallPolicyArn=spare)
    gone = _poll(lambda: _absent(lambda: nfw.describe_firewall_policy(FirewallPolicyArn=spare)),
                 lambda c: c[0] != _SUCCEEDED, timeout_s=300.0, interval_s=5.0,
                 description=f"unused policy {spare} deleted")
    expected_gone = ("ResourceNotFoundException",
                     "No object with the provided name or resource identifier was found")
    assert gone == expected_gone, (
        f"positive control: the deleted unused policy now answers {gone!r}, expected {expected_gone!r}")


_SUCCEEDED = "<succeeded>"


def _absent(fn) -> tuple[str, str | None]:
    """The (code, message) fn() raises, or (_SUCCEEDED, None) while the resource is still there."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    return _SUCCEEDED, None


# ===== helpers =====
#: A firewall measured PROVISIONING -> READY in about six minutes on real AWS and its endpoints take
#: minutes more to release; the tail is unbounded, so every wait is a poll against this deadline.
_NFW_DEADLINE_S = 1500
#: One teardown window per run, shared by every cleanup, inside the suite's 900 s cleanup budget.
_NFW_TEARDOWN_S = 840


def _teardown_left(teardown_deadline) -> float:
    """Seconds left in this run's teardown window, which opens at its first teardown call."""
    return max(teardown_deadline.setdefault("t", time.monotonic() + _NFW_TEARDOWN_S) - time.monotonic(), 0.0)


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


def _error(fn) -> tuple[str, str | None]:
    """The (code, message) fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


_RETRYABLE = ("DependencyViolation", "IncorrectState", "InvalidState", "InUse", "Pending",
              "still in use", "still exist in route table")


def _retry_delete(ctx, call, what: str, teardown_deadline) -> None:
    """One teardown call, retried every 2 s while a dependency drains; raises if it never converges."""
    budget_s = _teardown_left(teardown_deadline)
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        try:
            call()
            return
        except Exception as exc:  # noqa: BLE001 - re-raised below; only not-found is absorbed
            last = exc
            text = f"{type(exc).__name__} {exc}"
            if "NotFound" in text or "does not exist" in text or "ResourceNotFound" in text:
                return
            if not any(t in text for t in _RETRYABLE):
                raise
            time.sleep(2)
    raise AssertionError(f"could not delete {what} within {budget_s}s: {last}") from last


def _azs(ec2, n: int) -> list[str]:
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]]
    assert len(zones) >= n, f"region has {len(zones)} available zones {zones!r}; need {n}"
    return sorted(zones)[:n]


def _name(tag: str, rtype: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": [{"Key": "Name", "Value": tag}]}]


def _vpc(ctx, ec2, cidr: str, tag: str, teardown_deadline) -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_name(tag, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(ctx, lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}", teardown_deadline))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str, teardown_deadline) -> str:
    sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_name(tag, "subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_delete(ctx, lambda: ec2.delete_subnet(SubnetId=sid), f"subnet {sid}",
                                         teardown_deadline))
    return sid


def _route_table(ctx, ec2, vpc: str, subnet: str | None, tag: str, teardown_deadline) -> str:
    """A custom route table, explicitly associated with `subnet` when one is given."""
    rt = ec2.create_route_table(VpcId=vpc, TagSpecifications=_name(tag, "route-table"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _retry_delete(ctx, lambda: ec2.delete_route_table(RouteTableId=rt),
                                         f"route table {rt}", teardown_deadline))
    if subnet:
        assoc = ec2.associate_route_table(RouteTableId=rt, SubnetId=subnet)["AssociationId"]
        ctx.on_cleanup(lambda: _retry_delete(ctx,
            lambda: ec2.disassociate_route_table(AssociationId=assoc), f"association {assoc}", teardown_deadline))
    return rt


def _igw(ctx, ec2, tag: str, teardown_deadline) -> str:
    igw = ec2.create_internet_gateway(TagSpecifications=_name(tag, "internet-gateway"))[
        "InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _retry_delete(ctx, lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                                         f"internet gateway {igw}", teardown_deadline))
    return igw


def _attach_igw(ctx, ec2, igw: str, vpc: str, teardown_deadline) -> None:
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: _retry_delete(ctx,
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
        f"igw attachment {igw}/{vpc}", teardown_deadline))


def _routes(ec2, rt: str) -> list[tuple]:
    """(destination, target) per route, order-free; the target is whichever *Id key is set."""
    out = []
    for r in ec2.describe_route_tables(RouteTableIds=[rt])["RouteTables"][0]["Routes"]:
        target = next((r[k] for k in ("GatewayId", "TransitGatewayId", "NatGatewayId",
                                      "NetworkInterfaceId", "VpcPeeringConnectionId") if r.get(k)),
                      None)
        out.append((r.get("DestinationCidrBlock"), target))
    return sorted(out)


#: The firewall policy: no rule groups, both stateless defaults forward to the stateful engine.
_POLICY = {
    "StatelessDefaultActions": ["aws:forward_to_sfe"],
    "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
}


def _policy(ctx, nfw, name: str, teardown_deadline) -> str:
    """A firewall policy; its cleanup retries while a firewall still references it."""
    arn = nfw.create_firewall_policy(FirewallPolicyName=name, FirewallPolicy=dict(_POLICY))[
        "FirewallPolicyResponse"]["FirewallPolicyArn"]
    ctx.on_cleanup(lambda: _retry_delete(ctx, lambda: nfw.delete_firewall_policy(FirewallPolicyArn=arn),
                                         f"firewall policy {arn}", teardown_deadline))
    return arn


def _firewall(ctx, nfw, name: str, policy: str, vpc: str, subnets: list[str], teardown_deadline) -> dict:
    """create_firewall's response; cleanup deletes and waits until it no longer describes."""
    made = nfw.create_firewall(FirewallName=name, FirewallPolicyArn=policy, VpcId=vpc,
                               SubnetMappings=[{"SubnetId": s} for s in subnets])
    arn = made["Firewall"]["FirewallArn"]
    ctx.on_cleanup(lambda: _drop_firewall(ctx, nfw, arn, teardown_deadline))
    return made


def _drop_firewall(ctx, nfw, arn: str, teardown_deadline) -> None:
    """Delete (unless already deleting), then poll until DescribeFirewall raises not-found."""
    status = _firewall_status(nfw, arn)
    if status == "GONE":
        return
    if status != "DELETING":
        _retry_delete(ctx, lambda: nfw.delete_firewall(FirewallArn=arn), f"firewall {arn}", teardown_deadline)
    _poll(lambda: _firewall_status(nfw, arn), lambda s: s == "GONE",
          timeout_s=_teardown_left(teardown_deadline), interval_s=2.0,
          description=f"firewall {arn} deleted")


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


def _two_az_vpc(ctx, ec2, cidr16: str, tag: str, teardown_deadline) -> tuple[str, list[str], list[str]]:
    """A VPC with one /24 in each of two zones (maxAzs 2, cidrMask 24)."""
    azs = _azs(ec2, 2)
    base = cidr16.split(".")
    vpc = _vpc(ctx, ec2, cidr16, tag, teardown_deadline)
    subs = [_subnet(ctx, ec2, vpc, f"{base[0]}.{base[1]}.{i}.0/24", az, tag, teardown_deadline)
            for i, az in enumerate(azs)]
    return vpc, subs, azs


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
