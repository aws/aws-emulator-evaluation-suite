"""replication-group-tags-follow-onto-member-cluster."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-group-tags-follow-onto-member-cluster"
GROUP = "tagging"
SERVICES = ["elasticache"]

_NODE_TYPE = "cache.t4g.micro"
_ENGINE_VERSION = "8.0"
_MAX_DELAY_S = 20.0


def _budget(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _read_group(ec, group_id: str) -> dict | None:
    try:
        return ec.describe_replication_groups(ReplicationGroupId=group_id)["ReplicationGroups"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
            return None
        raise


def _until(ctx, probe, what: str, wanted_s: float = 1500.0):
    """Call ``probe`` until it returns something truthy; raise naming ``what`` at the deadline."""
    deadline = time.monotonic() + _budget(ctx, wanted_s)
    delay = 2.0
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}")
        time.sleep(delay)
        delay = min(delay * 2, _MAX_DELAY_S)


def _delete_group(ctx, ec, group_id: str) -> None:
    """Delete the group once it accepts a delete, then wait until a describe no longer finds it."""
    deadline = time.monotonic() + _budget(ctx, 1500.0)
    delay = 2.0
    requested = False
    while True:
        group = _read_group(ec, group_id)
        if group is None:
            return
        if not requested and group["Status"] in ("available", "create-failed"):
            ec.delete_replication_group(ReplicationGroupId=group_id)
            requested = True
        if time.monotonic() > deadline:
            raise AssertionError(f"replication group still listed with status {group['Status']!r}")
        time.sleep(delay)
        delay = min(delay * 2, _MAX_DELAY_S)


def _delete_subnet_group(ec, name: str) -> None:
    try:
        ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "CacheSubnetGroupNotFoundFault":
            raise


def _tag_map(ec, arn: str) -> dict:
    """The resource's tags; ``{}`` while its replication group is not available to list them."""
    try:
        listed = ec.list_tags_for_resource(ResourceName=arn)["TagList"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidReplicationGroupState":
            return {}
        raise
    return {t["Key"]: t.get("Value") for t in listed}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tags sent with CreateReplicationGroup appear on its member cache cluster, and a tag later
    added to or removed from the group is added to or removed from that cluster too.

    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/Tagging-Resources.html
    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/APIReference/API_Tag.html
    """
    ec = ctx.client("elasticache")
    net = ctx.network()
    subnet_group = ctx.unique_name("sim2real-rgtag-sn-").lower()
    group_id = ctx.unique_name("sim2real-rgtag-").lower()[:40]
    owner_value = f"team-{uuid.uuid4().hex[:10]}"
    later_value = f"cc-{uuid.uuid4().hex[:8]}"

    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnet_group,
        CacheSubnetGroupDescription="sim2real subnets for a tagged replication group",
        SubnetIds=net.subnet_ids[:2],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_subnet_group(ec, subnet_group))

    created = ec.create_replication_group(
        ReplicationGroupId=group_id,
        ReplicationGroupDescription="sim2real tag propagation",
        Engine="valkey",
        EngineVersion=_ENGINE_VERSION,
        CacheNodeType=_NODE_TYPE,
        NumCacheClusters=1,
        TransitEncryptionEnabled=True,
        CacheSubnetGroupName=subnet_group,
        SecurityGroupIds=[net.security_group_id],
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "owner", "Value": owner_value}],
    )["ReplicationGroup"]
    ctx.on_cleanup(lambda: _delete_group(ctx, ec, group_id))
    group_arn = created["ARN"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:elasticache:{re.escape(ctx.region)}:{ctx.account}:replicationgroup:"
        rf"{re.escape(group_id)}",
        group_arn,
    ), f"CreateReplicationGroup returned an ARN of unexpected shape: {group_arn!r}"

    ready = _until(
        ctx,
        lambda: (g := _read_group(ec, group_id)) is not None and g["Status"] == "available" and g,
        "the replication group to become available",
    )
    members = ready["MemberClusters"]
    assert len(members) == 1, f"a one-node group should list one member cluster, got {members!r}"
    cluster = ec.describe_cache_clusters(CacheClusterId=members[0])["CacheClusters"][0]
    assert cluster.get("ReplicationGroupId") == group_id, (
        f"member cluster reports group {cluster.get('ReplicationGroupId')!r}, expected {group_id!r}"
    )
    cluster_arn = cluster["ARN"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:elasticache:{re.escape(ctx.region)}:{ctx.account}:cluster:"
        rf"{re.escape(members[0])}",
        cluster_arn,
    ), f"member cluster ARN has an unexpected shape: {cluster_arn!r}"

    group_tags = _until(ctx, lambda: _tag_map(ec, group_arn), "the group's tags to list", 300.0)
    assert group_tags.get("owner") == owner_value, (
        f"group tags should hold owner={owner_value!r}, got {group_tags!r}"
    )
    on_member = _until(
        ctx, lambda: (m := _tag_map(ec, cluster_arn)).get("owner") == owner_value and m,
        "the create-time tag on the member cluster", 300.0,
    )
    assert on_member.get("sim2real") == CHECK, (
        f"member cluster should carry every create-time tag, got {on_member!r}"
    )

    ec.add_tags_to_resource(ResourceName=group_arn, Tags=[{"Key": "costcenter", "Value": later_value}])
    after_add = _until(
        ctx, lambda: (m := _tag_map(ec, cluster_arn)).get("costcenter") == later_value and m,
        "a tag added to the group to reach the member cluster", 300.0,
    )
    assert after_add.get("owner") == owner_value, (
        f"adding a tag must keep the earlier ones on the member, got {after_add!r}"
    )

    ec.remove_tags_from_resource(ResourceName=group_arn, TagKeys=["owner"])
    after_remove = _until(
        ctx, lambda: "owner" not in (m := _tag_map(ec, cluster_arn)) and m,
        "a tag removed from the group to leave the member cluster", 300.0,
    )
    assert after_remove.get("costcenter") == later_value, (
        f"removing one tag must leave the others on the member, got {after_remove!r}"
    )
    final_group = _until(
        ctx, lambda: "owner" not in (m := _tag_map(ec, group_arn)) and m,
        "the removed tag to leave the group", 300.0,
    )
    assert final_group == {"sim2real": CHECK, "costcenter": later_value}, (
        f"group tags after add and remove should be sim2real and costcenter, got {final_group!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
