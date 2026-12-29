"""async-durability-needs-cluster-mode-and-graviton-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "async-durability-needs-cluster-mode-and-graviton-rejected"
GROUP = "replication-group-durability"
SERVICES = ["elasticache"]

# large-instance: never provisioned; every request stops at a refusal or a missing user group.
_SUPPORTED_NODE = "cache.m7g.large"


def _rejection(call) -> tuple[str, str]:
    """The (code, message) pair ``call`` is rejected with; acceptance is raised as a failure."""
    try:
        got = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, the create returned {got!r}")


def _await_gone(ctx, ec, rg_id: str) -> None:
    """If a create was accepted, delete ``rg_id`` and read until it is reported not found."""
    left = ctx.time_left()
    limit = time.monotonic() + (1500.0 if left is None else max(5.0, min(1500.0, left - 30.0)))
    deleted = False
    gap_s = 2.0
    while True:
        try:
            rg = ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"][0]
        except ClientError as err:
            if err.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
                return
            raise
        if not deleted and rg["Status"] in ("available", "create-failed"):
            ec.delete_replication_group(ReplicationGroupId=rg_id)
            deleted = True
        if time.monotonic() > limit:
            raise AssertionError(f"replication group stayed with status {rg['Status']!r}")
        time.sleep(gap_s)
        gap_s = min(gap_s * 2, 20.0)


def _remove_subnet_group(ec, name: str) -> None:
    try:
        ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
    except ClientError as err:
        if err.response["Error"]["Code"] != "CacheSubnetGroupNotFoundFault":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Async durability clears validation for a cluster-mode Valkey 9.0 group on a Graviton node with
    a replica per shard; the same request with cluster mode disabled, or on a t4g node, is refused.
    """
    ec = ctx.client("elasticache")
    net = ctx.network()
    rg_id = ctx.unique_name("sim2real-dur-")
    subnets = ctx.unique_name("sim2real-dur-sng-")
    # A user group never created: a request that clears the durability rules stops at its lookup,
    # so no node is ever built.
    unknown_users = ctx.unique_name("sim2real-dur-noug-").lower()

    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnets,
        CacheSubnetGroupDescription="sim2real durability shape subnets",
        SubnetIds=net.subnet_ids[:2],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_subnet_group(ec, subnets))

    def durable(**shape):
        return ec.create_replication_group(
            ReplicationGroupId=rg_id,
            ReplicationGroupDescription="sim2real async durability shape",
            Engine="valkey",
            EngineVersion="9.0",
            Durability="async",
            MultiAZEnabled=True,
            AutomaticFailoverEnabled=True,
            TransitEncryptionEnabled=True,
            CacheSubnetGroupName=subnets,
            SecurityGroupIds=[net.security_group_id],
            UserGroupIds=[unknown_users],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
            **shape,
        )

    sharded = dict(ClusterMode="enabled", NumNodeGroups=1, ReplicasPerNodeGroup=1)
    ctx.on_cleanup(lambda: _await_gone(ctx, ec, rg_id))

    unsharded = _rejection(
        lambda: durable(CacheNodeType=_SUPPORTED_NODE, ClusterMode="disabled", NumCacheClusters=2)
    )
    assert unsharded == (
        "InvalidParameterCombination",
        "Durability is supported only when cluster mode is enabled",
    ), (
        f"async durability with cluster mode disabled was answered with {unsharded!r}"
    )

    burstable = _rejection(lambda: durable(CacheNodeType="cache.t4g.micro", **sharded))
    assert burstable == (
        "InvalidParameterValue",
        "Durability is not supported for the node type selected. Please select a supported node type.",
    ), (
        f"async durability on a t4g node was answered with {burstable!r}"
    )

    nothing = _rejection(lambda: ec.describe_replication_groups(ReplicationGroupId=rg_id))
    assert nothing == (
        "ReplicationGroupNotFoundFault",
        f"ReplicationGroup {rg_id} not found.",
    ), f"after the refusals the identifier read back as {nothing!r}"

    accepted = _rejection(lambda: durable(CacheNodeType=_SUPPORTED_NODE, **sharded))
    assert accepted == (
        "UserGroupNotFound",
        f"User group {unknown_users} not found.",
    ), f"the supported async durability shape did not reach the user group lookup: {accepted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
