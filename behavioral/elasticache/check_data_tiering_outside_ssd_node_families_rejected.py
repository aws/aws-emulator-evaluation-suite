"""data-tiering-outside-ssd-node-families-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-tiering-outside-ssd-node-families-rejected"
GROUP = "replication-group-data-tiering"
SERVICES = ["elasticache"]

# large-instance: never provisioned; each request ends at a refusal or a missing user group.
_TIERED_NODE = "cache.r6gd.xlarge"
_SMALL_NODE = "cache.t4g.micro"


def _refusal_of(call) -> tuple[str, str]:
    """What ``call`` is refused with, as (code, message); being accepted fails the check."""
    try:
        returned = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the create was expected to be refused, it answered {returned!r}")


def _settle_absent(ctx, ec, rg_id: str) -> None:
    """Delete ``rg_id`` should it exist, reading until the service no longer finds it."""
    left = ctx.time_left()
    end = time.monotonic() + (1500.0 if left is None else max(5.0, min(1500.0, left - 30.0)))
    requested = False
    step = 2.0
    while True:
        try:
            rg = ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"][0]
        except ClientError as err:
            if err.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
                return
            raise
        if not requested and rg["Status"] in ("available", "create-failed"):
            ec.delete_replication_group(ReplicationGroupId=rg_id)
            requested = True
        if time.monotonic() > end:
            raise AssertionError(f"replication group did not go away; status {rg['Status']!r}")
        time.sleep(step)
        step = min(step * 2, 20.0)


def _forget_subnet_group(ec, name: str) -> None:
    try:
        ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
    except ClientError as err:
        if err.response["Error"]["Code"] != "CacheSubnetGroupNotFoundFault":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Data tiering runs only on SSD node families: enabling it on a t4g node is refused, an r6gd
    node without it is refused too, and r6gd with it clears validation to the user group lookup.
    """
    ec = ctx.client("elasticache")
    net = ctx.network()
    rg_id = ctx.unique_name("sim2real-dtier-")
    subnets = ctx.unique_name("sim2real-dtier-sng-")
    # Never created: a request that clears the tiering rules stops at this lookup, building nothing.
    ghost_users = ctx.unique_name("sim2real-dtier-noug-").lower()

    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnets,
        CacheSubnetGroupDescription="sim2real data tiering subnets",
        SubnetIds=net.subnet_ids[:2],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _forget_subnet_group(ec, subnets))

    def tiered(node_type: str, enabled: bool):
        return ec.create_replication_group(
            ReplicationGroupId=rg_id,
            ReplicationGroupDescription="sim2real data tiering node family",
            Engine="valkey",
            CacheNodeType=node_type,
            NumCacheClusters=1,
            DataTieringEnabled=enabled,
            TransitEncryptionEnabled=True,
            CacheSubnetGroupName=subnets,
            SecurityGroupIds=[net.security_group_id],
            UserGroupIds=[ghost_users],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    ctx.on_cleanup(lambda: _settle_absent(ctx, ec, rg_id))

    small = _refusal_of(lambda: tiered(_SMALL_NODE, True))
    assert small == (
        "InvalidParameterCombination",
        f"Data tiering is not supported for the node type {_SMALL_NODE}.",
    ), (
        f"data tiering on a t4g node was answered with {small!r}"
    )

    untiered = _refusal_of(lambda: tiered(_TIERED_NODE, False))
    assert untiered == (
        "InvalidParameterCombination",
        f"When using the {_TIERED_NODE} node type, you must enable data tiering.",
    ), (
        f"an r6gd node without data tiering was answered with {untiered!r}"
    )

    none_made = _refusal_of(lambda: ec.describe_replication_groups(ReplicationGroupId=rg_id))
    assert none_made == (
        "ReplicationGroupNotFoundFault",
        f"ReplicationGroup {rg_id} not found.",
    ), f"after the refusals the identifier read back as {none_made!r}"

    cleared = _refusal_of(lambda: tiered(_TIERED_NODE, True))
    assert cleared == (
        "UserGroupNotFound",
        f"User group {ghost_users} not found.",
    ), f"r6gd with data tiering did not reach the user group lookup: {cleared!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
