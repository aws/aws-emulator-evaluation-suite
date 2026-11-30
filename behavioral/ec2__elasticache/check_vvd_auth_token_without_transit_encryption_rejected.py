"""vvd-auth-token-without-transit-encryption-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "vvd-auth-token-without-transit-encryption-rejected"
GROUP = "cache-network"
SERVICES = ["ec2", "elasticache"]

_BAD_NODE_TYPE = "cache.zz.micro"
_AUTH_MESSAGE = "The AUTH token is only supported when encryption-in-transit is enabled"
_BAD_NODE_TYPE_MESSAGE = f"Invalid Cache Node Type: {_BAD_NODE_TYPE}."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateReplicationGroup pins InvalidParameterValue to the one field that is actually
    wrong: an AUTH token without transit encryption reads about AUTH, an unknown node type reads
    about the node type instead, and the identical request with a real node type succeeds."""
    ec2, ec = ctx.client("ec2"), ctx.client("elasticache")
    tag = ctx.unique_name("sim2real-vvd-auth-")
    good_rg = ctx.unique_name("s2r-vvd-good-")
    bad_rg = ctx.unique_name("s2r-vvd-bad-")
    net = _network(ctx, ec2, tag)
    _csg(ctx, ec, tag, net["subnets"])
    ctx.on_cleanup(lambda: _drop_rg(ec, bad_rg))
    ctx.on_cleanup(lambda: _drop_rg(ec, good_rg))

    def attempt(rg_id, **over):
        from botocore.exceptions import ClientError

        try:
            ec.create_replication_group(**_rg_args(rg_id, tag, **over))
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        raise AssertionError("the call succeeded; real AWS rejects it")

    code, msg = attempt(bad_rg, TransitEncryptionEnabled=False, AuthToken="abcdefghijklmnop1234")
    assert code == "InvalidParameterValue", f"AUTH without TLS raised {code!r}"
    assert msg == _AUTH_MESSAGE, f"the AUTH refusal reads {msg!r}"
    code, msg = attempt(bad_rg, CacheNodeType=_BAD_NODE_TYPE)
    assert code == "InvalidParameterValue", f"the unknown node type raised {code!r}"
    assert msg == _BAD_NODE_TYPE_MESSAGE, f"the node-type refusal reads {msg!r}"
    code = _absent_code(lambda: ec.describe_replication_groups(ReplicationGroupId=bad_rg))
    assert code == "ReplicationGroupNotFoundFault", f"a refused group describes ({code!r})"

    # Positive control: the identical request, varying only the node type back to a real one,
    # succeeds -- pinning the refusal above to cache.zz.micro, not to the network or subnet group.
    ec.create_replication_group(**_rg_args(good_rg, tag))
    rg = _poll_available(ec, good_rg)
    assert rg["CacheNodeType"] == "cache.t3.micro", f"expected cache.t3.micro, got {rg['CacheNodeType']!r}"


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
    ctx.on_cleanup(_retrying_teardown(
        lambda: ec.delete_cache_subnet_group(CacheSubnetGroupName=name),
        busy=("CacheSubnetGroupInUse", "InvalidCacheSubnetGroupState"),
        not_found=("CacheSubnetGroupNotFoundFault",),
        timeout_s=1500.0,
        interval_s=15.0,
    ))
    return out


def _rg_args(rg_id: str, group: str, **over) -> dict:
    """The reference trajectory's CreateReplicationGroup request, one field overridable."""
    args = dict(ReplicationGroupId=rg_id, ReplicationGroupDescription="Valkey cluster for storage application",
                Engine="valkey", EngineVersion="8.0", CacheNodeType="cache.t3.micro",
                NumCacheClusters=1, CacheSubnetGroupName=group, TransitEncryptionEnabled=True,
                Tags=[{"Key": "sim2real", "Value": CHECK}])
    args.update(over)
    return args


def _drop_rg(ec, rg_id: str) -> None:
    """Teardown for a replication group a negative probe might have created after all."""
    _retrying_teardown(
        lambda: ec.delete_replication_group(ReplicationGroupId=rg_id, RetainPrimaryCluster=False),
        busy=("InvalidReplicationGroupState", "InvalidReplicationGroupStateFault"),
        not_found=("ReplicationGroupNotFoundFault",),
        timeout_s=900.0,
        interval_s=20.0,
    )()


def _azs(ec2, n: int = 2) -> list[str]:
    """The first n AVAILABLE zones in API order, which is how the reference trajectory picks them."""
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    assert len(zones) >= n, (
        f"region {ec2.meta.region_name!r} has {len(zones)} available zones; this check needs {n}"
    )
    return zones[:n]


def _retrying_teardown(undo, *, busy: tuple[str, ...], not_found: tuple[str, ...],
                        timeout_s: float = 200.0, interval_s: float = 5.0):
    """A cleanup retried while a dependency drains; the final attempt raises, as every other
    outcome does (references/cleanup-and-leaks.md#a-failed-delete-raises)."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code not in busy or time.monotonic() >= deadline:
                    raise
                time.sleep(interval_s)

    return run_undo


def _vpc(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16") -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_retrying_teardown(
        lambda: ec2.delete_vpc(VpcId=vpc),
        busy=("DependencyViolation",),
        not_found=("InvalidVpcID.NotFound",),
    ))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> dict:
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az, TagSpecifications=[
        {"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": tag}]}])["Subnet"]
    sid = sub["SubnetId"]
    ctx.on_cleanup(_retrying_teardown(
        lambda: ec2.delete_subnet(SubnetId=sid),
        busy=("DependencyViolation",),
        not_found=("InvalidSubnetID.NotFound",),
    ))
    return sub


def _absent_code(fn) -> str:
    """The error code fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _poll_available(ec, rg_id: str, timeout_s: float = 900.0, interval_s: float = 20.0) -> dict:
    """Poll a replication group to its terminal 'available' state; raises on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"][0]
        if last["Status"] == "available":
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{rg_id} did not reach 'available' within {timeout_s}s; last={last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
