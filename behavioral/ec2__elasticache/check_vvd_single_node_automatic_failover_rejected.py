"""vvd-single-node-automatic-failover-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "vvd-single-node-automatic-failover-rejected"
GROUP = "cache-network"
SERVICES = ["ec2", "elasticache"]

#: Create -> leaves "creating" takes several minutes; AWS bounds neither, so the deadline is sized
#: for the tail (matches the GROUP's happy-path check on the same network shape).
_AVAILABLE_DEADLINE_S = 1500
_GONE_DEADLINE_S = 900


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Automatic failover on a ONE-node replication group is InvalidParameterCombination.

    Failover needs a replica to promote, so AutomaticFailoverEnabled (or MultiAZEnabled) on a
    NumCacheClusters=1 request is refused and creates nothing; the same request with neither succeeds.
    """
    ec2, ec = ctx.client("ec2"), ctx.client("elasticache")
    tag = ctx.unique_name("sim2real-vvd-fo-")
    ctrl = ctx.unique_name("s2r-vvd-fo-ctrl-")
    rg = ctx.unique_name("s2r-vvd-fo-")
    net = _network(ctx, ec2, tag)
    group = _csg(ctx, ec, tag, net["subnets"])
    assert group["VpcId"] == net["vpc"], f"the subnet group resolved {group['VpcId']!r}"

    # Positive control: the baseline one-node request, with neither flag, is accepted and settles.
    # The wait happens here, in the body, so cleanup only has to delete and wait for GONE — its
    # own budget cannot also cover the up-to-_AVAILABLE_DEADLINE_S wait to leave "creating".
    made = ec.create_replication_group(**_rg_args(ctrl, tag))["ReplicationGroup"]
    ctx.on_cleanup(lambda: _drop_rg_and_wait(ec, ctrl, _AVAILABLE_DEADLINE_S + _GONE_DEADLINE_S))
    assert made["Status"] == "creating", f"the one-node baseline request answered status {made['Status']!r}"
    status = _poll_until(lambda: _rg_status(ec, ctrl), lambda s: s != "creating",
                         timeout_s=_AVAILABLE_DEADLINE_S, interval_s=15.0,
                         description=f"{ctrl} leaving creating")
    assert status == "available", f"the baseline one-node request settled in {status!r}"

    ctx.on_cleanup(lambda: _teardown_rg(ec, rg))
    got = _error(lambda: ec.create_replication_group(**_rg_args(rg, tag, AutomaticFailoverEnabled=True)))
    want = ("InvalidParameterCombination",
            "When using automatic failover, there must be at least 2 cache clusters in the replication group.")
    assert got == want, f"failover on one node raised {got!r}, expected {want!r}"
    got = _error(lambda: ec.create_replication_group(
        **_rg_args(rg, tag, AutomaticFailoverEnabled=True, MultiAZEnabled=True)))
    want = ("InvalidParameterCombination",
            "When using automatic failover, there must be at least 2 cache clusters in the replication group.")
    assert got == want, f"Multi-AZ failover on one node raised {got!r}, expected {want!r}"
    got = _error(lambda: ec.describe_replication_groups(ReplicationGroupId=rg))
    want = ("ReplicationGroupNotFoundFault", f"ReplicationGroup {rg} not found.")
    assert got == want, f"the refused group describes {got!r}, expected {want!r}"


def _network(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16", n: int = 2) -> dict:
    """The trajectory's network: a /16 VPC and one /24 per zone in the first n available zones."""
    vpc = _vpc(ctx, ec2, tag, cidr)
    zones = _azs(ec2, n)
    base = cidr.rsplit(".", 2)[0]
    subs = [_subnet(ctx, ec2, vpc, f"{base}.{i}.0/24", az, tag)["SubnetId"]
            for i, az in enumerate(zones, start=1)]
    return {"vpc": vpc, "zones": zones, "subnets": subs}


def _csg(ctx, ec, name: str, subnets: list[str], desc: str = "storage app subnet group") -> dict:
    out = ec.create_cache_subnet_group(CacheSubnetGroupName=name, CacheSubnetGroupDescription=desc,
                                       SubnetIds=subnets)["CacheSubnetGroup"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec.delete_cache_subnet_group(CacheSubnetGroupName=name), f"cache subnet group {name}"))
    return out


def _rg_args(rg_id: str, group: str, **over) -> dict:
    """The reference trajectory's CreateReplicationGroup request, one field overridable."""
    args = dict(ReplicationGroupId=rg_id, ReplicationGroupDescription="Valkey cluster for storage application",
                Engine="valkey", EngineVersion="8.0", CacheNodeType="cache.t3.micro",
                NumCacheClusters=1, CacheSubnetGroupName=group, TransitEncryptionEnabled=True)
    args.update(over)
    return args


def _poll_until(probe, predicate, *, timeout_s, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not observed within {timeout_s}s; last saw {last!r}")


def _rg_status(ec, rg_id: str) -> str:
    from botocore.exceptions import ClientError

    try:
        return ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"][0]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
            return "GONE"
        raise


def _drop_rg_and_wait(ec, rg_id: str, deadline_s: float) -> None:
    """Delete the positive control once it can be deleted, then wait for it to disappear.

    A `creating` group refuses DeleteReplicationGroup, so this waits past that state first.
    """
    end = time.monotonic() + deadline_s
    while time.monotonic() < end:
        status = _rg_status(ec, rg_id)
        if status == "GONE":
            return
        if status in ("available", "create-failed"):
            try:
                ec.delete_replication_group(ReplicationGroupId=rg_id, RetainPrimaryCluster=False)
            except Exception as exc:  # noqa: BLE001
                if "InvalidReplicationGroupState" not in str(exc):
                    raise
        time.sleep(15)
    raise RuntimeError(f"replication group {rg_id} still present after {deadline_s}s")


def _teardown_rg(ec, rg_id: str) -> None:
    """Delete a replication group a negative probe might have created after all; raises on a
    failure that is not the group's own not-found code."""
    from botocore.exceptions import ClientError

    try:
        ec.delete_replication_group(ReplicationGroupId=rg_id, RetainPrimaryCluster=False)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ReplicationGroupNotFoundFault":
            raise


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. A call that SUCCEEDS is the strongest finding a negative
    can make, so it raises rather than returning a falsy sentinel that reads like a code mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it")


def _azs(ec2, n: int = 2) -> list[str]:
    """The first n AVAILABLE zones in API order, which is how the reference trajectory picks them."""
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    assert len(zones) >= n, (
        f"region {ec2.meta.region_name!r} has {len(zones)} available zones; this check needs {n}"
    )
    return zones[:n]


def _retry_delete(call, what: str) -> None:
    """One teardown call, retried while a dependency drains; raises when it cannot complete."""
    last = None
    for _ in range(40):
        try:
            call()
            return
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            last = exc
            text = str(exc)
            if "NotFound" in text or "does not exist" in text:
                return
            if "DependencyViolation" not in text and "InUse" not in text:
                break
            time.sleep(5)
    raise RuntimeError(f"could not delete {what}: {last}")


def _vpc(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16") -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> dict:
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az, TagSpecifications=[
        {"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": tag}]}])["Subnet"]
    sid = sub["SubnetId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_subnet(SubnetId=sid), f"subnet {sid}"))
    return sub


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
