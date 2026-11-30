"""vvd-replication-group-id-over-forty-chars-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vvd-replication-group-id-over-forty-chars-rejected"
GROUP = "cache-network"
SERVICES = ["ec2", "elasticache"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A replication group id past 40 characters, or not a valid identifier, is InvalidParameterValue.

    Exactly 40 characters clears the identifier rule and falls through to the next validation
    instead, pinning the 40-character boundary against the 41-character refusal.
    """
    ec2, ec = ctx.client("ec2"), ctx.client("elasticache")
    tag = ctx.unique_name("sim2real-vvd-id-")
    net = _network(ctx, ec2, tag)
    _csg(ctx, ec, tag, net["subnets"])
    stem = ctx.unique_name("s2r-vvd-")
    long_id = (stem + "x" * 41)[:41]
    # The net targets the only id real AWS could accept; a 41-character id cannot even be created.
    ctx.on_cleanup(_teardown(
        lambda: ec.delete_replication_group(ReplicationGroupId=long_id[:40], RetainPrimaryCluster=False),
        "ReplicationGroupNotFoundFault"))

    def attempt(rg_id: str) -> tuple[str, str]:
        try:
            ec.create_replication_group(**_rg_args(rg_id, tag, EngineVersion="6.2"))
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        raise AssertionError("the call succeeded; real AWS rejects it")

    got = attempt(long_id)
    want = ("InvalidParameterValue", "Replication Group ID cannot be longer than 40 characters.")
    assert got == want, f"a 41-character id raised {got!r}, expected {want!r}"

    identifier_error = (
        "InvalidParameterValue",
        "Replication Group ID specified is not a valid identifier. Identifiers must begin with a "
        "letter; must contain only ASCII letters, digits, and hyphens; and must not end with a "
        "hyphen or contain two consecutive hyphens.",
    )
    for bad in ("1" + stem[1:], stem + "-", stem.replace("-", "--", 1)):
        got = attempt(bad)
        assert got == identifier_error, f"the identifier {bad!r} raised {got!r}, expected {identifier_error!r}"

    # Control: exactly 40 characters passes the identifier rule, so the same request fails on the
    # NEXT validation instead — the engine version this request deliberately gets wrong.
    got = attempt(long_id[:40])
    want = ("InvalidParameterCombination", "Cannot find version 6.2 for valkey")
    assert got == want, (
        f"a 40-character id should clear identifier validation and fail on the engine version; "
        f"got {got!r}, expected {want!r}"
    )

    got = _absent(lambda: ec.describe_replication_groups(ReplicationGroupId=long_id[:40]))
    want = ("ReplicationGroupNotFoundFault", f"ReplicationGroup {long_id[:40]} not found.")
    assert got == want, f"a refused group describes as {got!r}, expected {want!r}"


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
    ctx.on_cleanup(_teardown_retry(
        lambda: ec.delete_cache_subnet_group(CacheSubnetGroupName=name),
        not_found=("CacheSubnetGroupNotFoundFault",), retry=("CacheSubnetGroupInUse",)))
    return out


def _rg_args(rg_id: str, group: str, **over) -> dict:
    """The reference trajectory's CreateReplicationGroup request, one field overridable."""
    args = dict(ReplicationGroupId=rg_id, ReplicationGroupDescription="Valkey cluster for storage application",
                Engine="valkey", EngineVersion="8.0", CacheNodeType="cache.t3.micro",
                NumCacheClusters=1, CacheSubnetGroupName=group, TransitEncryptionEnabled=True)
    args.update(over)
    return args


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _teardown_retry(undo, *, not_found: tuple[str, ...], retry: tuple[str, ...]):
    """Like ``_teardown``, retried while a ``retry`` code means a dependency is still draining."""

    def run_undo() -> None:
        for _ in range(40):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code not in retry:
                    raise
                time.sleep(5)
        raise AssertionError(f"still {retry!r} after 40 retries of 5s")

    return run_undo


def _azs(ec2, n: int = 2) -> list[str]:
    """The first n AVAILABLE zones in API order, which is how the reference trajectory picks them."""
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    assert len(zones) >= n, (
        f"region {ec2.meta.region_name!r} has {len(zones)} available zones; this check needs {n}"
    )
    return zones[:n]


def _vpc(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16") -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown_retry(lambda: ec2.delete_vpc(VpcId=vpc),
                                   not_found=("InvalidVpcID.NotFound",), retry=("DependencyViolation",)))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> dict:
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az, TagSpecifications=[
        {"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": tag}]}])["Subnet"]
    sid = sub["SubnetId"]
    ctx.on_cleanup(_teardown_retry(lambda: ec2.delete_subnet(SubnetId=sid),
                                   not_found=("InvalidSubnetID.NotFound",), retry=("DependencyViolation",)))
    return sub


def _absent(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
