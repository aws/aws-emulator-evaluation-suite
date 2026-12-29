"""sync-durability-on-burstable-node-type-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sync-durability-on-burstable-node-type-rejected"
GROUP = "durability"
SERVICES = ["elasticache"]

# Durability is offered on Graviton R, M and C families only; a T node is outside that set.
_NODE_TYPE = "cache.t4g.micro"
_ENGINE_VERSION = "9.0"
_PARAMETER_GROUP = "default.valkey9.cluster.on"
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_group(ctx, ec, group_id: str) -> None:
    """Delete the group if one exists, then wait until a describe no longer finds it."""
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


def _wait_available(ctx, ec, group_id: str) -> dict:
    """Poll until the group reads available; any other terminal status fails the check."""
    deadline = time.monotonic() + _budget(ctx, 1200.0)
    delay = 2.0
    while True:
        group = _read_group(ec, group_id)
        status = None if group is None else group["Status"]
        if status == "available":
            return group
        if status == "create-failed":
            raise AssertionError("the accepted replication group reached create-failed")
        if time.monotonic() > deadline:
            raise AssertionError(f"replication group never became available; last status {status!r}")
        time.sleep(delay)
        delay = min(delay * 2, _MAX_DELAY_S)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateReplicationGroup refuses Durability sync on a burstable T node type, which is outside
    the node families durability supports, and creates no group; the identical request without
    Durability is accepted and provisions to available on that node type.

    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/Durability.Limitations.html
    """
    ec = ctx.client("elasticache")
    net = ctx.network()
    subnet_group = ctx.unique_name("sim2real-durt-sn-").lower()
    group_id = ctx.unique_name("sim2real-durt-").lower()[:40]

    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnet_group,
        CacheSubnetGroupDescription="sim2real subnets for a durability refusal",
        SubnetIds=net.subnet_ids[:2],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_subnet_group(ec, subnet_group))

    request = {
        "ReplicationGroupId": group_id,
        "ReplicationGroupDescription": "sim2real durability refusal",
        "Engine": "valkey",
        "EngineVersion": _ENGINE_VERSION,
        "CacheNodeType": _NODE_TYPE,
        "CacheParameterGroupName": _PARAMETER_GROUP,
        "ClusterMode": "enabled",
        "NumNodeGroups": 1,
        "ReplicasPerNodeGroup": 1,
        "AutomaticFailoverEnabled": True,
        "MultiAZEnabled": True,
        "TransitEncryptionEnabled": True,
        "CacheSubnetGroupName": subnet_group,
        "SecurityGroupIds": [net.security_group_id],
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }

    # Registered first: a target that wrongly accepts the request still gets its group deleted.
    ctx.on_cleanup(lambda: _delete_group(ctx, ec, group_id))
    refused = _refusal(lambda: ec.create_replication_group(**request, Durability="sync"))
    assert refused == (
        "InvalidParameterValue",
        "Durability is not supported for the node type selected. Please select a supported node type.",
    ), (
        f"Durability sync on {_NODE_TYPE} gave {refused!r}"
    )
    assert _read_group(ec, group_id) is None, "the refused create must leave no replication group"

    # The same request with the durability input removed is accepted and provisions.
    ec.create_replication_group(**request)
    group = _wait_available(ctx, ec, group_id)
    got = (group["CacheNodeType"], group.get("ClusterEnabled"), len(group.get("MemberClusters", [])))
    assert got == (_NODE_TYPE, True, 2), (
        f"the accepted group reads (node type, cluster enabled, members) {got!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
