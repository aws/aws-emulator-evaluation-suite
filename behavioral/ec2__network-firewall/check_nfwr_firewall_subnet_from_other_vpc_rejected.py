"""nfwr-firewall-subnet-from-other-vpc-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "nfwr-firewall-subnet-from-other-vpc-rejected"
GROUP = "firewall-placement"
SERVICES = ["ec2", "network-firewall"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A firewall mapped to a subnet from a different VPC than VpcId is refused and nothing is
    created; the same call with the VpcId's own subnet is accepted.
    """
    # One teardown deadline per run, started by the first teardown that runs.
    teardown_deadline: dict = {}
    ec2, nfw = ctx.client("ec2"), ctx.client("network-firewall")
    tag = ctx.unique_name("sim2real-nfwr-xvpc-")
    (az,) = _azs(ec2, 1)
    dmz = _vpc(ctx, ec2, "10.2.0.0/16", tag + "-dmz", teardown_deadline)
    dmz_sub = _subnet(ctx, ec2, dmz, "10.2.0.0/24", az, tag + "-dmz", teardown_deadline)
    workload = _vpc(ctx, ec2, "10.1.0.0/16", tag + "-workload", teardown_deadline)
    wl_sub = _subnet(ctx, ec2, workload, "10.1.0.0/24", az, tag + "-workload", teardown_deadline)
    policy = _policy(ctx, nfw, tag + "-pol", teardown_deadline)

    bad_name = tag + "-bad"
    code, message = _error(lambda: _firewall(ctx, nfw, bad_name, policy, dmz, [wl_sub], teardown_deadline))
    assert code == "InvalidRequestException", (
        f"a subnet from another VPC returned {code!r}, expected InvalidRequestException")
    assert message == "Given subnet(s) is/are not from the given VPC", (
        f"a subnet from another VPC was refused with {message!r}")
    absent_code, absent_message = _error(lambda: nfw.describe_firewall(FirewallName=bad_name))
    assert absent_code == "ResourceNotFoundException", (
        f"the refused firewall {bad_name!r} still describes (got {absent_code!r})")
    assert absent_message == "No object with the provided name or resource identifier was found", (
        f"the refused firewall's describe-not-found carried {absent_message!r}")

    good = _firewall(ctx, nfw, tag + "-good", policy, dmz, [dmz_sub], teardown_deadline)["Firewall"]
    assert (good["VpcId"], [m["SubnetId"] for m in good["SubnetMappings"]]) == (dmz, [dmz_sub]), (
        f"positive control created {good['VpcId']!r} / {good['SubnetMappings']!r}")
    listed = [f["FirewallName"] for f in nfw.list_firewalls(VpcIds=[dmz])["Firewalls"]]
    assert listed == [tag + "-good"], f"ListFirewalls(VpcIds=[DMZ]) returned {listed!r}"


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


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be rejected, but it SUCCEEDED and returned {result!r}")


_RETRYABLE = ("DependencyViolation", "IncorrectState", "InvalidState", "InUse", "Pending",
              "still in use", "still exist in route table")


def _retry_delete(ctx, call, what: str, teardown_deadline) -> None:
    """One teardown call, retried every 2 s while a dependency drains, inside the run's teardown
    window; a final failure raises."""
    deadline = time.monotonic() + _teardown_left(teardown_deadline)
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
            time.sleep(2)
    raise RuntimeError(f"could not delete {what}: {last}")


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


#: No rule groups; both stateless defaults forward to the stateful engine.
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
    """Delete (unless already deleting), then poll until DescribeFirewall raises."""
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
