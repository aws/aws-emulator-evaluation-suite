"""durability-switch-to-async-settles-available-with-encryption."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durability-switch-to-async-settles-available-with-encryption"
GROUP = "durability"
SERVICES = ["elasticache"]

# Durability needs a Graviton general-purpose, memory or network node; t4g is not offered.
_NODE_TYPE = "cache.m6g.large"
_ENGINE_VERSION = "9.0"
_PARAMETER_GROUP = "default.valkey9.cluster.on"
_MAX_POLL_S = 20


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _group_or_none(ec, group_id: str) -> dict | None:
    try:
        return ec.describe_replication_groups(ReplicationGroupId=group_id)["ReplicationGroups"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
            return None
        raise


def _await(ctx, ec, group_id: str, settled, what: str) -> dict:
    """Read the group until ``settled(group)`` holds; a failed create or the deadline raises."""
    deadline = time.monotonic() + _cap(ctx, 1700.0)
    delay = 2.0
    while True:
        group = _group_or_none(ec, group_id)
        if group is not None and settled(group):
            return group
        status = None if group is None else group["Status"]
        if status == "create-failed" or time.monotonic() > deadline:
            raise AssertionError(f"replication group never reached {what}; last status {status!r}")
        time.sleep(delay)
        delay = min(delay * 2, _MAX_POLL_S)


def _remove_group(ctx, ec, group_id: str) -> None:
    """Delete the group once it is deletable, then wait until a read reports it gone."""
    deadline = time.monotonic() + _cap(ctx, 1700.0)
    delay = 2.0
    asked = False
    while True:
        group = _group_or_none(ec, group_id)
        if group is None:
            return
        if not asked and group["Status"] in ("available", "create-failed"):
            ec.delete_replication_group(ReplicationGroupId=group_id)
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"replication group still present, status {group['Status']!r}")
        time.sleep(delay)
        delay = min(delay * 2, _MAX_POLL_S)


def _drop_subnet_group(ec, name: str) -> None:
    try:
        ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "CacheSubnetGroupNotFoundFault":
            raise


def _settled(group: dict) -> bool:
    return group["Status"] == "available" and not group.get("PendingModifiedValues")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Switching a Valkey 9.0 cluster created without durability to async in place settles back to
    available, reporting async as both the set and effective durability, at-rest encryption still on.
    """
    ec = ctx.client("elasticache")
    net = ctx.network()
    subnet_group = ctx.unique_name("sim2real-durab-sng-")
    group_id = ctx.unique_name("sim2real-durab-")

    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnet_group,
        CacheSubnetGroupDescription="sim2real durability subnets",
        SubnetIds=net.subnet_ids[:2],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_subnet_group(ec, subnet_group))

    created = ec.create_replication_group(
        ReplicationGroupId=group_id,
        ReplicationGroupDescription="sim2real durability switch",
        Engine="valkey",
        EngineVersion=_ENGINE_VERSION,
        CacheNodeType=_NODE_TYPE,
        CacheParameterGroupName=_PARAMETER_GROUP,
        ClusterMode="enabled",
        NumNodeGroups=1,
        ReplicasPerNodeGroup=1,
        AutomaticFailoverEnabled=True,
        MultiAZEnabled=True,
        TransitEncryptionEnabled=True,
        CacheSubnetGroupName=subnet_group,
        SecurityGroupIds=[net.security_group_id],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ReplicationGroup"]
    ctx.on_cleanup(lambda: _remove_group(ctx, ec, group_id))
    assert created["ReplicationGroupId"] == group_id, (
        f"create echoed id {created['ReplicationGroupId']!r}, expected the one sent"
    )

    before = _await(ctx, ec, group_id, _settled, "available after create")
    assert (before.get("Durability"), before.get("EffectiveDurability")) == (None, None), (
        "a group created without durability should report neither durability field; it reads "
        f"{(before.get('Durability'), before.get('EffectiveDurability'))!r}"
    )
    assert before["AtRestEncryptionEnabled"] is True, (
        f"a Valkey 9.0 group should encrypt at rest by default; it reads {before.get('AtRestEncryptionEnabled')!r}"
    )

    ec.modify_replication_group(ReplicationGroupId=group_id, Durability="async", ApplyImmediately=True)
    after = _await(
        ctx, ec, group_id,
        lambda g: _settled(g) and g.get("EffectiveDurability") == "async",
        "available with async durability",
    )
    assert (after.get("Durability"), after.get("EffectiveDurability")) == ("async", "async"), (
        f"after the switch durability reads {(after.get('Durability'), after.get('EffectiveDurability'))!r}"
    )
    assert after["AtRestEncryptionEnabled"] is True, (
        f"at-rest encryption should stay on through the switch; it reads {after.get('AtRestEncryptionEnabled')!r}"
    )
    assert len(after["NodeGroups"]) == 1 and len(after["MemberClusters"]) == 2, (
        f"the switch should keep one shard of two nodes; got {len(after['NodeGroups'])} shard(s), "
        f"{len(after['MemberClusters'])} node(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
