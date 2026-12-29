"""global-datastore-upper-case-primary-id-is-stored-lower-case."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "global-datastore-upper-case-primary-id-is-stored-lower-case"
GROUP = "global-datastore"
SERVICES = ["elasticache"]

# Node type of the primary: a global datastore refuses burstable (t-family) nodes.
_NODE_TYPE = "cache.m5.large"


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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateGlobalReplicationGroup stores PrimaryReplicationGroupId in lower case: an upper-case
    spelling of an existing group's id founds the datastore, which then names that group in lower case.
    """
    ec = ctx.client("elasticache")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    subnet_group = ctx.unique_name("sim2real-gds-case-sng-").lower()
    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnet_group, CacheSubnetGroupDescription="sim2real global datastore case",
        SubnetIds=list(ctx.network().subnet_ids), Tags=tag)
    ctx.on_cleanup(lambda n=subnet_group: _remove_subnet_group(ec, n))

    rg_id = ctx.unique_name("sim2real-gds-case-").lower()
    ec.create_replication_group(
        ReplicationGroupId=rg_id, ReplicationGroupDescription="sim2real global datastore case",
        Engine="redis", CacheNodeType=_NODE_TYPE, NumCacheClusters=1,
        CacheSubnetGroupName=subnet_group, Tags=tag)
    ctx.on_cleanup(lambda r=rg_id: _remove_group(ec, r))

    _until(ctx, lambda: ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"][0]["Status"],
           lambda s: s == "available", 1200.0, "the primary replication group")

    sent = rg_id.upper()
    assert sent != rg_id and sent.lower() == rg_id, f"the upper-case spelling {sent!r} is not distinct"
    suffix = ctx.unique_name("case").lower().replace("-", "")[-20:]
    created = ec.create_global_replication_group(
        GlobalReplicationGroupIdSuffix=suffix, PrimaryReplicationGroupId=sent)["GlobalReplicationGroup"]
    gid = created["GlobalReplicationGroupId"]
    ctx.on_cleanup(lambda g=gid: _remove_global(ec, g))
    assert gid.endswith(f"-{suffix}"), f"global datastore id {gid!r} does not end in the suffix sent"

    found = _until(
        ctx,
        lambda: ec.describe_global_replication_groups(
            GlobalReplicationGroupId=gid, ShowMemberInfo=True)["GlobalReplicationGroups"][0],
        lambda g: g["Status"] == "primary-only", 600.0, "the global datastore")
    members = [(m["ReplicationGroupId"], m["ReplicationGroupRegion"], m["Role"]) for m in found["Members"]]
    assert members == [(rg_id, ctx.region, "PRIMARY")], (
        f"the datastore founded with {sent!r} lists members {members!r}")

    group = _until(
        ctx,
        lambda: ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"][0],
        lambda g: bool(g.get("GlobalReplicationGroupInfo")) and g["Status"] == "available",
        600.0, "the primary's global membership")
    info = group["GlobalReplicationGroupInfo"]
    assert info == {"GlobalReplicationGroupId": gid, "GlobalReplicationGroupMemberRole": "PRIMARY"}, (
        f"the primary reports membership {info!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
