"""global-datastore-burstable-primary-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "global-datastore-burstable-primary-rejected"
GROUP = "global-datastore"
SERVICES = ["elasticache"]

_BURSTABLE = "cache.t4g.micro"
# Node type of the primary: a global datastore refuses burstable (t-family) nodes.
_SUPPORTED = "cache.m5.large"


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _until(ctx, read, done, wanted_s: float, what: str):
    """Poll ``read()`` with backoff until ``done(value)``; raise naming ``what`` at the deadline."""
    left = ctx.time_left()
    cap = wanted_s if left is None else max(5.0, min(wanted_s, left - 120.0))
    end = time.monotonic() + cap
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} never settled; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _remove_global(ec, gid: str) -> None:
    """Delete the global datastore, keeping its primary for its own teardown, until it no longer reads."""
    end = time.monotonic() + 900.0
    pause = 2.0
    while True:
        try:
            status = ec.describe_global_replication_groups(
                GlobalReplicationGroupId=gid)["GlobalReplicationGroups"][0]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "GlobalReplicationGroupNotFoundFault":
                return
            raise
        if status in ("primary-only", "available"):
            ec.delete_global_replication_group(
                GlobalReplicationGroupId=gid, RetainPrimaryReplicationGroup=True)
        if time.monotonic() > end:
            raise AssertionError(f"global datastore {gid} still {status!r} after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _remove_group(ec, rg_id: str) -> None:
    """Delete the replication group once it is idle, then wait until it is unlisted."""
    end = time.monotonic() + 1500.0
    pause = 2.0
    while True:
        try:
            status = ec.describe_replication_groups(
                ReplicationGroupId=rg_id)["ReplicationGroups"][0]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
                return
            raise
        if status in ("available", "create-failed"):
            ec.delete_replication_group(ReplicationGroupId=rg_id)
        if time.monotonic() > end:
            raise AssertionError(f"replication group {rg_id} still {status!r} after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _remove_subnet_group(ec, name: str) -> None:
    try:
        ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "CacheSubnetGroupNotFoundFault":
            raise


def _suffixed(ec, suffix: str) -> list:
    """Ids of every listed global datastore whose id ends in ``suffix``."""
    return [g["GlobalReplicationGroupId"]
            for page in ec.get_paginator("describe_global_replication_groups").paginate()
            for g in page["GlobalReplicationGroups"]
            if g["GlobalReplicationGroupId"].endswith(f"-{suffix}")]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A primary on a burstable node cannot found a global datastore (InvalidParameterValue, none
    created); once that group is scaled to a supported large node the identical request succeeds.
    """
    ec = ctx.client("elasticache")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    subnet_group = ctx.unique_name("sim2real-gds-node-sng-").lower()
    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnet_group, CacheSubnetGroupDescription="sim2real global datastore node",
        SubnetIds=list(ctx.network().subnet_ids), Tags=tag)
    ctx.on_cleanup(lambda n=subnet_group: _remove_subnet_group(ec, n))

    rg_id = ctx.unique_name("sim2real-gds-node-").lower()
    ec.create_replication_group(
        ReplicationGroupId=rg_id, ReplicationGroupDescription="sim2real global datastore node",
        Engine="redis", CacheNodeType=_BURSTABLE, NumCacheClusters=1,
        CacheSubnetGroupName=subnet_group, Tags=tag)
    ctx.on_cleanup(lambda r=rg_id: _remove_group(ec, r))

    suffix = ctx.unique_name("node").lower().replace("-", "")[-20:]
    # Registered before the refused request, so a datastore it wrongly founds is still removed.
    ctx.on_cleanup(lambda s=suffix: [_remove_global(ec, g) for g in _suffixed(ec, s)])

    group = _until(ctx, lambda: ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"][0],
                   lambda g: g["Status"] == "available", 1200.0, "the burstable primary")
    member = group["MemberClusters"][0]

    refusal = _refused(lambda: ec.create_global_replication_group(
        GlobalReplicationGroupIdSuffix=suffix, PrimaryReplicationGroupId=rg_id))
    assert refusal == ("InvalidParameterValue", "Global replication group is not supported for the node type."), (
        f"founding a global datastore on {_BURSTABLE} answered {refusal!r}")
    after_refusal = ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"][0]
    assert not after_refusal.get("GlobalReplicationGroupInfo"), (
        f"the refused primary reports membership {after_refusal.get('GlobalReplicationGroupInfo')!r}")
    assert _suffixed(ec, suffix) == [], "a global datastore with the refused suffix is listed"

    ec.modify_replication_group(
        ReplicationGroupId=rg_id, CacheNodeType=_SUPPORTED, ApplyImmediately=True)
    # The group can still read available before the scaling starts, so wait on the node type too.
    _until(ctx, lambda: ec.describe_cache_clusters(CacheClusterId=member)["CacheClusters"][0],
           lambda n: n["CacheNodeType"] == _SUPPORTED and n["CacheClusterStatus"] == "available",
           1200.0, "the scaled primary node")
    _until(ctx, lambda: ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"][0]["Status"],
           lambda s: s == "available", 600.0, "the scaled primary")

    gid = ec.create_global_replication_group(
        GlobalReplicationGroupIdSuffix=suffix,
        PrimaryReplicationGroupId=rg_id)["GlobalReplicationGroup"]["GlobalReplicationGroupId"]
    assert gid.endswith(f"-{suffix}"), f"global datastore id {gid!r} does not end in the suffix sent"
    found = _until(
        ctx,
        lambda: ec.describe_global_replication_groups(
            GlobalReplicationGroupId=gid, ShowMemberInfo=True)["GlobalReplicationGroups"][0],
        lambda g: g["Status"] == "primary-only", 600.0, "the global datastore")
    shape = (found["CacheNodeType"], [(m["ReplicationGroupId"], m["Role"]) for m in found["Members"]])
    assert shape == (_SUPPORTED, [(rg_id, "PRIMARY")]), f"the global datastore reads {shape!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
