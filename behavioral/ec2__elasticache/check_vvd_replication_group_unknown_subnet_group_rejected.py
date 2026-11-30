"""vvd-replication-group-unknown-subnet-group-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "vvd-replication-group-unknown-subnet-group-rejected"
GROUP = "cache-network"
SERVICES = ["ec2", "elasticache"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateReplicationGroup naming a subnet group that does not exist is CacheSubnetGroupNotFoundFault.

    Real AWS refuses up front and creates nothing. Swapping in an existing subnet group plus one
    other bad field moves the refusal to InvalidParameterCombination, pinning it to the reference.
    """
    ec2, ec = ctx.client("ec2"), ctx.client("elasticache")
    tag = ctx.unique_name("sim2real-vvd-rgsg-")
    rg = ctx.unique_name("s2r-vvd-")
    ctx.on_cleanup(lambda: _drop_rg(ec, rg))
    net = _network(ctx, ec2, tag)
    missing = ctx.unique_name("sim2real-vvd-nosg-")

    got = _error(lambda: ec.create_replication_group(**_rg_args(rg, missing)))
    want = ("CacheSubnetGroupNotFoundFault", f"Cache subnet group '{missing}' does not exist.")
    assert got == want, f"a dangling subnet group raised {got!r}, expected {want!r}"
    got = _error(lambda: ec.describe_replication_groups(ReplicationGroupId=rg))
    want = ("ReplicationGroupNotFoundFault", f"ReplicationGroup {rg} not found.")
    assert got == want, f"the refused group describes ({got!r}), expected {want!r}"

    _csg(ctx, ec, tag, net["subnets"])
    got = _error(lambda: ec.create_replication_group(**_rg_args(rg, tag, EngineVersion="6.2")))
    want = ("InvalidParameterCombination", "Cannot find version 6.2 for valkey")
    assert got == want, (
        f"with the subnet group resolved, the bad engine version raised {got!r}, expected {want!r}"
    )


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


def _drop_rg(ec, rg_id: str) -> None:
    """Net for a replication group a negative probe might have created after all."""
    try:
        ec.delete_replication_group(ReplicationGroupId=rg_id, RetainPrimaryCluster=False)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "ReplicationGroupNotFoundFault" not in str(exc):
            raise


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded; real AWS rejects it. It returned {result!r}")


def _azs(ec2, n: int = 2) -> list[str]:
    """The first n AVAILABLE zones in API order, which is how the reference trajectory picks them."""
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    assert len(zones) >= n, (
        f"region {ec2.meta.region_name!r} has {len(zones)} available zones; this check needs {n}"
    )
    return zones[:n]


def _retry_delete(call, what: str) -> None:
    """One teardown call, retried while a dependency drains; raises on a non-transient failure."""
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
                raise
            time.sleep(5)
    raise AssertionError(f"could not delete {what}: {last}")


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
