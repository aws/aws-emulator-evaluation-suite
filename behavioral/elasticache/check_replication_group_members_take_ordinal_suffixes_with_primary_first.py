"""replication-group-members-take-ordinal-suffixes-with-primary-first."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-group-members-take-ordinal-suffixes-with-primary-first"
GROUP = "replication-group-membership"
SERVICES = ["elasticache"]


def _refused(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an accepted call raises with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, not refused: {answer!r}")


def _deadline(ctx, wanted: float) -> float:
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return time.monotonic() + max(5.0, min(wanted, left - 90.0))


def _read_group(ec, group_id: str) -> dict | None:
    try:
        return ec.describe_replication_groups(ReplicationGroupId=group_id)["ReplicationGroups"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
            return None
        raise


def _until_available(ctx, ec, group_id: str) -> dict:
    until = _deadline(ctx, 1500.0)
    pause = 2.0
    while True:
        group = _read_group(ec, group_id)
        status = None if group is None else group["Status"]
        if status == "available":
            return group
        if status == "create-failed" or time.monotonic() > until:
            raise AssertionError(f"the group never became available; last status {status!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _delete_group(ctx, ec, group_id: str) -> None:
    """Delete the group once it can be deleted, then wait until a read finds it gone."""
    until = _deadline(ctx, 1500.0)
    pause = 2.0
    requested = False
    while True:
        group = _read_group(ec, group_id)
        if group is None:
            return
        if not requested and group["Status"] in ("available", "create-failed"):
            ec.delete_replication_group(ReplicationGroupId=group_id)
            requested = True
        if time.monotonic() > until:
            raise AssertionError(f"group {group_id} still present with status {group['Status']!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _delete_subnet_group(ec, name: str) -> None:
    try:
        ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "CacheSubnetGroupNotFoundFault":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A two-node replication group names its nodes <group>-001 and <group>-002, the primary
    being -001 and the read replica -002, and no third ordinal exists as a cache cluster.

    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/Replication.CreatingReplGroup.NoExistingCluster.Classic.html
    """
    ec = ctx.client("elasticache")
    net = ctx.network()
    subnet_group = ctx.unique_name("sim2real-ordinal-sn-")
    group_id = ctx.unique_name("sim2real-ordinal-")
    first, second, third = (f"{group_id}-{n:03d}" for n in (1, 2, 3))

    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnet_group,
        CacheSubnetGroupDescription="sim2real member ordinal naming",
        SubnetIds=net.subnet_ids[:2],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=subnet_group: _delete_subnet_group(ec, n))

    made = ec.create_replication_group(
        ReplicationGroupId=group_id,
        ReplicationGroupDescription="sim2real member ordinal naming",
        Engine="valkey",
        CacheNodeType="cache.t4g.micro",
        NumCacheClusters=2,
        AutomaticFailoverEnabled=False,
        TransitEncryptionEnabled=True,
        CacheSubnetGroupName=subnet_group,
        SecurityGroupIds=[net.security_group_id],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ReplicationGroup"]
    ctx.on_cleanup(lambda g=group_id: _delete_group(ctx, ec, g), holds_earlier=True)
    assert made["ReplicationGroupId"] == group_id, (
        f"the create answered group id {made['ReplicationGroupId']!r}, not the one sent"
    )
    assert sorted(made["MemberClusters"]) == [first, second], (
        f"the create answered members {made['MemberClusters']!r}, expected {[first, second]!r}"
    )

    group = _until_available(ctx, ec, group_id)
    assert sorted(group["MemberClusters"]) == [first, second], (
        f"the available group lists members {group['MemberClusters']!r}"
    )
    shards = group["NodeGroups"]
    assert len(shards) == 1, f"a cluster-mode-disabled group reports {len(shards)} node groups"
    roles = {m["CacheClusterId"]: m["CurrentRole"] for m in shards[0]["NodeGroupMembers"]}
    assert roles == {first: "primary", second: "replica"}, (
        f"node roles by cluster id are {roles!r}; the -001 node should be the primary"
    )

    for cluster_id in (first, second):
        node = ec.describe_cache_clusters(
            CacheClusterId=cluster_id, ShowCacheNodeInfo=True
        )["CacheClusters"][0]
        seen = (node["CacheClusterId"], node["ReplicationGroupId"], node["Engine"],
                [n["CacheNodeId"] for n in node["CacheNodes"]])
        assert seen == (cluster_id, group_id, "valkey", ["0001"]), (
            f"cache cluster {cluster_id} reads id, group, engine and nodes {seen!r}"
        )

    missing = _refused(lambda: ec.describe_cache_clusters(CacheClusterId=third))
    assert missing == ("CacheClusterNotFound", f"CacheCluster not found: {third}"), (
        f"the unused ordinal {third} read back as {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
