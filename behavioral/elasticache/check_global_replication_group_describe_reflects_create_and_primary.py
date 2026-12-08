"""global-replication-group-describe-reflects-create-and-primary."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "global-replication-group-describe-reflects-create-and-primary"
GROUP = "global-datastore"
SERVICES = ["elasticache"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
# large-instance: a Global datastore refuses burstable node types; m5.large is the smallest it takes.
_NODE_TYPE = "cache.m5.large"
_DESCRIPTION = "global datastore created with this description"


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(30.0, min(want, left - 120.0))


def _until(read, done, budget_s, what):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _rg(ec, rg_id):
    try:
        return ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
            return None
        raise


def _grg(ec, grg_id):
    try:
        return ec.describe_global_replication_groups(
            GlobalReplicationGroupId=grg_id, ShowMemberInfo=True,
        )["GlobalReplicationGroups"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "GlobalReplicationGroupNotFoundFault":
            return None
        raise


def _remove_grg(ec, grg_id, budget_s=900.0):
    current = _grg(ec, grg_id)
    if current is None:
        return
    if current["Status"] not in ("deleting",):
        _until(lambda: _grg(ec, grg_id),
               lambda g: g is None or g["Status"] in ("primary-only", "available"),
               budget_s, "global datastore settle before delete")
        if _grg(ec, grg_id) is not None:
            ec.delete_global_replication_group(
                GlobalReplicationGroupId=grg_id, RetainPrimaryReplicationGroup=True,
            )
    _until(lambda: _grg(ec, grg_id), lambda g: g is None, budget_s, "global datastore deletion")


def _remove_rg(ec, rg_id, budget_s=1200.0):
    current = _rg(ec, rg_id)
    if current is None:
        return
    if current["Status"] != "deleting":
        # Leaving a Global datastore puts the primary through modifying; delete once it settles.
        _until(lambda: _rg(ec, rg_id), lambda g: g is None or g["Status"] == "available",
               budget_s, "replication group settle before delete")
        if _rg(ec, rg_id) is not None:
            ec.delete_replication_group(ReplicationGroupId=rg_id)
    _until(lambda: _rg(ec, rg_id), lambda g: g is None, budget_s, "replication group deletion")


def _remove_subnet_group(ec, name):
    try:
        ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "CacheSubnetGroupNotFoundFault":
            raise


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeGlobalReplicationGroups answers the description CreateGlobalReplicationGroup set and
    the primary's engine, node type, version and encryption, with the primary as its one member,
    and the primary's own read names the datastore back."""
    ec = ctx.client("elasticache")
    subnet_group = ctx.unique_name("sim2real-gds-sg-")
    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnet_group, CacheSubnetGroupDescription="global datastore subnets",
        SubnetIds=ctx.network().subnet_ids[:2], Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _remove_subnet_group(ec, subnet_group))

    rg_id = ctx.unique_name("sim2real-gds-")
    made = ec.create_replication_group(
        ReplicationGroupId=rg_id, ReplicationGroupDescription="global datastore primary",
        Engine="redis", CacheNodeType=_NODE_TYPE, NumCacheClusters=1,
        AutomaticFailoverEnabled=False, TransitEncryptionEnabled=True,
        CacheSubnetGroupName=subnet_group, Tags=_TAGS,
    )["ReplicationGroup"]
    ctx.on_cleanup(lambda: _remove_rg(ec, rg_id))
    assert made["ReplicationGroupId"] == rg_id, f"create answered id {made['ReplicationGroupId']!r}"
    primary = _until(lambda: _rg(ec, rg_id), lambda g: g is not None and g["Status"] == "available",
                     _budget(ctx, 1200.0), "primary available")
    member_cluster = primary["MemberClusters"][0]
    assert re.fullmatch(rf"{re.escape(rg_id)}-\d+", member_cluster), (
        f"the primary's member cluster id {member_cluster!r} is not the group id with a node number"
    )
    engine_version = ec.describe_cache_clusters(
        CacheClusterId=member_cluster)["CacheClusters"][0]["EngineVersion"]

    # The suffix must start with a letter, so a fixed letter leads the unique tail.
    suffix = "g" + ctx.unique_name("gds").replace("-", "")[-11:]
    grg = ec.create_global_replication_group(
        GlobalReplicationGroupIdSuffix=suffix, GlobalReplicationGroupDescription=_DESCRIPTION,
        PrimaryReplicationGroupId=rg_id,
    )["GlobalReplicationGroup"]
    grg_id = grg["GlobalReplicationGroupId"]
    ctx.on_cleanup(lambda gid=grg_id: _remove_grg(ec, gid))
    assert re.fullmatch(rf"[a-z]+-{re.escape(suffix)}", grg_id), (
        f"the Global datastore id {grg_id!r} is not a prefix joined to the suffix {suffix!r}"
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:elasticache::\d{{12}}:globalreplicationgroup:{re.escape(grg_id)}",
        grg.get("ARN", ""),
    ), f"CreateGlobalReplicationGroup returned an ARN of unexpected shape: {grg.get('ARN')!r}"

    read = _until(
        lambda: _grg(ec, grg_id),
        lambda g: g is not None and g["Status"] in ("primary-only", "available")
        and [m.get("Status") for m in g.get("Members", [])] == ["associated"],
        _budget(ctx, 900.0), "Global datastore settled with an associated primary",
    )
    assert read["GlobalReplicationGroupDescription"] == _DESCRIPTION, (
        f"the read answered description {read['GlobalReplicationGroupDescription']!r}"
    )
    members = [(m["ReplicationGroupId"], m["ReplicationGroupRegion"], m["Role"])
               for m in read["Members"]]
    assert members == [(rg_id, ctx.region, "PRIMARY")], f"the read answered members {members!r}"
    inherited = (read["Engine"], read["EngineVersion"], read["CacheNodeType"],
                 read["TransitEncryptionEnabled"])
    assert inherited == ("redis", engine_version, _NODE_TYPE, True), (
        f"engine/version/node type/transit encryption read {inherited!r}, expected the primary's "
        f"{('redis', engine_version, _NODE_TYPE, True)!r}"
    )

    listed = [
        g for page in ec.get_paginator("describe_global_replication_groups").paginate()
        for g in page["GlobalReplicationGroups"] if g["GlobalReplicationGroupId"] == grg_id
    ]
    assert [g["GlobalReplicationGroupDescription"] for g in listed] == [_DESCRIPTION], (
        f"the unfiltered listing answered {listed!r} for the datastore"
    )

    info = _rg(ec, rg_id).get("GlobalReplicationGroupInfo")
    assert info == {"GlobalReplicationGroupId": grg_id, "GlobalReplicationGroupMemberRole": "PRIMARY"}, (
        f"the primary's own read answered GlobalReplicationGroupInfo {info!r}"
    )

    _remove_grg(ec, grg_id, budget_s=_budget(ctx, 900.0))
    _remove_rg(ec, rg_id, budget_s=_budget(ctx, 1200.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
