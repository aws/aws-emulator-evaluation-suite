"""vvd-valkey-engine-version-not-offered-rejected."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "vvd-valkey-engine-version-not-offered-rejected"
GROUP = "cache-network"
SERVICES = ["ec2", "elasticache"]


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A valkey engine version absent from the catalogue is refused (InvalidParameterCombination).

    6.2 (a valid Redis version) and a version past the catalogue are refused, while
    DescribeCacheEngineVersions for valkey lists 8.0 and neither refused version.
    """
    ec2, ec = ctx.client("ec2"), ctx.client("elasticache")
    tag = ctx.unique_name("sim2real-vvd-ver-")
    rg = ctx.unique_name("s2r-vvd-")
    ctx.on_cleanup(lambda: _drop_rg(ec, rg))
    net = _network(ctx, ec2, tag)
    _csg(ctx, ec, tag, net["subnets"])

    offered = set()
    for page in ec.get_paginator("describe_cache_engine_versions").paginate(Engine="valkey"):
        offered.update(v["EngineVersion"] for v in page["CacheEngineVersions"])
    assert "8.0" in offered, f"valkey's catalogue {sorted(offered)!r} lacks the trajectory's 8.0"
    for bad in ("6.2", "99.0"):
        assert bad not in offered, f"valkey's catalogue {sorted(offered)!r} unexpectedly offers {bad}"
        got = _error(lambda b=bad: ec.create_replication_group(**_rg_args(rg, tag, EngineVersion=b)))
        want = ("InvalidParameterCombination", f"Cannot find version {bad} for valkey")
        assert got == want, f"valkey {bad} raised {got!r}, expected {want!r}"
    got = _error(lambda: ec.describe_replication_groups(ReplicationGroupId=rg))
    want = ("ReplicationGroupNotFoundFault", f"ReplicationGroup {rg} not found.")
    assert got == want, f"a refused group describes: got {got!r}, expected {want!r}"


def _network(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16", n: int = 2) -> dict:
    """A /16 VPC and one /24 per zone in the first n available zones."""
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
    """A valkey 8.0 CreateReplicationGroup request, one field overridable."""
    args = dict(ReplicationGroupId=rg_id, ReplicationGroupDescription="Valkey cluster for storage application",
                Engine="valkey", EngineVersion="8.0", CacheNodeType="cache.t3.micro",
                NumCacheClusters=1, CacheSubnetGroupName=group, TransitEncryptionEnabled=True)
    args.update(over)
    return args


def _drop_rg(ec, rg_id: str) -> None:
    """Net for a replication group a negative probe might have created after all; never raises."""
    try:
        ec.delete_replication_group(ReplicationGroupId=rg_id, RetainPrimaryCluster=False)
    except Exception as exc:  # noqa: BLE001
        if "ReplicationGroupNotFoundFault" not in str(exc):
            raise RuntimeError(f"replication group {rg_id}: {exc}") from exc


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded; real AWS rejects it. It returned {result!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises. A call that SUCCEEDS is the strongest finding a negative
    can make, so it raises rather than returning a falsy sentinel that reads like a code mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it")


def _azs(ec2, n: int = 2) -> list[str]:
    """The first n AVAILABLE zones in API order."""
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    assert len(zones) >= n, (
        f"region {ec2.meta.region_name!r} has {len(zones)} available zones; this check needs {n}"
    )
    return zones[:n]


def _retry_delete(call, what: str) -> None:
    """One teardown call, retried while a dependency drains; a final failure raises."""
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


def _absent_code(fn) -> str:
    """The error code fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
