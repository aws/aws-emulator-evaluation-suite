"""create-replication-group-memcached-engine-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-replication-group-memcached-engine-rejected"
GROUP = "replication-group-engine"
SERVICES = ["elasticache"]

_NODE_TYPE = "cache.t4g.micro"
_MAX_POLL_S = 15


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


def _await_status(ctx, ec, group_id: str, status: str) -> dict:
    deadline = time.monotonic() + _cap(ctx, 1500.0)
    delay = 2.0
    while True:
        group = _group_or_none(ec, group_id)
        seen = None if group is None else group["Status"]
        if seen == status:
            return group
        if seen == "create-failed" or time.monotonic() > deadline:
            raise AssertionError(f"replication group never reached {status!r}; last status {seen!r}")
        time.sleep(delay)
        delay = min(delay * 2, _MAX_POLL_S)


def _remove_group(ctx, ec, group_id: str) -> None:
    """Delete the group once it is deletable, then wait until a read reports it gone."""
    deadline = time.monotonic() + _cap(ctx, 1500.0)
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A replication group takes only the valkey or redis engine: memcached is refused, nothing is
    left under the identifier, and the same request with valkey then creates the group.
    """
    ec = ctx.client("elasticache")
    net = ctx.network()
    subnet_group = ctx.unique_name("sim2real-rgeng-sng-")
    group_id = ctx.unique_name("sim2real-rgeng-")

    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnet_group,
        CacheSubnetGroupDescription="sim2real replication group engine subnets",
        SubnetIds=net.subnet_ids[:2],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_subnet_group(ec, subnet_group))

    def request(engine: str) -> dict:
        return dict(
            ReplicationGroupDescription="sim2real engine choice",
            Engine=engine,
            CacheNodeType=_NODE_TYPE,
            NumCacheClusters=1,
            TransitEncryptionEnabled=True,
            CacheSubnetGroupName=subnet_group,
            SecurityGroupIds=[net.security_group_id],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    ctx.on_cleanup(lambda: _remove_group(ctx, ec, group_id))
    got = _refusal(
        lambda: ec.create_replication_group(ReplicationGroupId=group_id, **request("memcached"))
    )
    assert got == (
        "InvalidParameterCombination",
        "Specified engine does not support replication.",
    ), f"memcached replication group refusal was {got!r}"

    absent = _refusal(lambda: ec.describe_replication_groups(ReplicationGroupId=group_id))
    assert absent == (
        "ReplicationGroupNotFoundFault",
        f"ReplicationGroup {group_id} not found.",
    ), f"after the refusal the identifier read back as {absent!r}"

    created = ec.create_replication_group(
        ReplicationGroupId=group_id, **request("valkey")
    )["ReplicationGroup"]
    ctx.on_cleanup(lambda: _remove_group(ctx, ec, group_id))
    assert created["ReplicationGroupId"] == group_id, (
        f"create echoed id {created['ReplicationGroupId']!r}, expected the one sent"
    )
    group = _await_status(ctx, ec, group_id, "available")
    assert group["Engine"] == "valkey", f"the created group reads engine {group.get('Engine')!r}"
    assert len(group["MemberClusters"]) == 1, (
        f"one cache cluster was requested; the group lists {group['MemberClusters']!r}"
    )
    member = ec.describe_cache_clusters(CacheClusterId=group["MemberClusters"][0])["CacheClusters"][0]
    assert (member["Engine"], member["ReplicationGroupId"]) == ("valkey", group_id), (
        f"the member node reads engine and group {(member['Engine'], member.get('ReplicationGroupId'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
