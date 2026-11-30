"""nfwr-dmz-firewall-round-trips-vpc-and-subnet-mappings."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "nfwr-dmz-firewall-round-trips-vpc-and-subnet-mappings"
GROUP = "firewall-placement"
SERVICES = ["ec2", "network-firewall"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeFirewall round-trips the DMZ VpcId, both subnet mappings and false protection
    defaults, and ListFirewalls(VpcIds) returns it for the DMZ VPC and nothing for the workload VPC.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_DescribeFirewall.html
    """
    ec2, nfw = ctx.client("ec2"), ctx.client("network-firewall")
    tag = ctx.unique_name("sim2real-nfwr-place-")
    dmz, subs, _azs_used = _two_az_vpc(ctx, ec2, "10.2.0.0/16", tag + "-dmz")
    workload = _vpc(ctx, ec2, "10.1.0.0/16", tag + "-workload")
    policy = _policy(ctx, nfw, tag + "-pol")
    made = _firewall(ctx, nfw, tag + "-out", policy, dmz, subs)["Firewall"]
    arn = made["FirewallArn"]

    got = nfw.describe_firewall(FirewallArn=arn)["Firewall"]
    assert got["FirewallName"] == tag + "-out", f"FirewallName {got['FirewallName']!r}"
    assert got["VpcId"] == dmz, f"the firewall reports VpcId {got['VpcId']!r}, created in {dmz}"
    assert got["FirewallPolicyArn"] == policy, f"FirewallPolicyArn {got['FirewallPolicyArn']!r}"
    mapped = sorted(m["SubnetId"] for m in got["SubnetMappings"])
    assert mapped == sorted(subs), f"SubnetMappings {got['SubnetMappings']!r}, expected {subs!r}"
    flags = {k: got.get(k) for k in ("DeleteProtection", "SubnetChangeProtection",
                                     "FirewallPolicyChangeProtection")}
    assert flags == {"DeleteProtection": False, "SubnetChangeProtection": False,
                     "FirewallPolicyChangeProtection": False}, f"protection defaults {flags!r}"

    in_dmz = [f["FirewallArn"] for f in nfw.list_firewalls(VpcIds=[dmz])["Firewalls"]]
    assert in_dmz == [arn], f"ListFirewalls(VpcIds=[DMZ]) returned {in_dmz!r}, expected [{arn!r}]"
    in_wl = nfw.list_firewalls(VpcIds=[workload])["Firewalls"]
    assert in_wl == [], f"ListFirewalls(VpcIds=[workload]) returned {in_wl!r}; no firewall is there"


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
