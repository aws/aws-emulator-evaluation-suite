"""global-datastore-from-redis-4-primary-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "global-datastore-from-redis-4-primary-rejected"
GROUP = "global-datastore"
SERVICES = ["elasticache"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
# The smallest node family a Global datastore accepts that also runs Redis OSS 4.0.10.
_NODE = "cache.m5.large"
_OLD_ENGINE = "4.0.10"
_FLOOR_ENGINE = "5.0.6"


def _time_for(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(30.0, min(want, left - 90.0))


def _wait_for(read, settled, budget_s: float, what: str):
    """Read until ``settled`` holds, backing off from 2 s; raise with the last read at ``budget_s``."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        seen = read()
        if settled(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s, last read {seen!r}")
        time.sleep(pause)
        # Provisioning and deletes run for minutes; a growing pause keeps the reads few.
        pause = min(pause * 2, 45.0)


def _group(ec, group_id: str):
    try:
        return ec.describe_replication_groups(ReplicationGroupId=group_id)["ReplicationGroups"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
            return None
        raise


def _datastore(ec, datastore_id: str):
    try:
        return ec.describe_global_replication_groups(
            GlobalReplicationGroupId=datastore_id, ShowMemberInfo=True,
        )["GlobalReplicationGroups"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "GlobalReplicationGroupNotFoundFault":
            return None
        raise


def _datastores_named(ec, suffix: str) -> list[str]:
    ids = []
    for page in ec.get_paginator("describe_global_replication_groups").paginate():
        for grg in page["GlobalReplicationGroups"]:
            if grg["GlobalReplicationGroupId"].endswith(f"-{suffix}"):
                ids.append(grg["GlobalReplicationGroupId"])
    return ids


def _drop_datastores(ec, suffix: str) -> None:
    """Delete every datastore this check named with ``suffix``, then wait until none lists."""
    for datastore_id in _datastores_named(ec, suffix):
        current = _wait_for(
            lambda d=datastore_id: _datastore(ec, d),
            lambda g: g is None or g["Status"] in ("primary-only", "available", "deleting"),
            600.0, "datastore settled before its delete",
        )
        if current is not None and current["Status"] != "deleting":
            try:
                # The primary is never removed with the datastore; it is deleted on its own after.
                ec.delete_global_replication_group(
                    GlobalReplicationGroupId=datastore_id, RetainPrimaryReplicationGroup=True,
                )
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "GlobalReplicationGroupNotFoundFault":
                    raise
        _wait_for(lambda d=datastore_id: _datastore(ec, d), lambda g: g is None,
                  600.0, "datastore deletion")


def _drop_group(ec, group_id: str) -> None:
    current = _wait_for(
        lambda: _group(ec, group_id),
        lambda g: g is None or g["Status"] in ("available", "deleting", "create-failed"),
        900.0, "replication group settled before its delete",
    )
    if current is not None and current["Status"] != "deleting":
        try:
            ec.delete_replication_group(ReplicationGroupId=group_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ReplicationGroupNotFoundFault":
                raise
    _wait_for(lambda: _group(ec, group_id), lambda g: g is None, 900.0,
              "replication group deletion")


def _drop_subnet_group(ec, name: str) -> None:
    try:
        ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "CacheSubnetGroupNotFoundFault":
            raise


def _refusal(fn) -> tuple[str, str]:
    """The code and message ``fn`` is refused with; an unexpected success raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGlobalReplicationGroup refuses a Redis OSS 4.0.10 primary with InvalidParameterValue
    and creates no datastore; once that same group is upgraded to 5.0.6 the identical call succeeds.

    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/Redis-Global-Datastores-Console.html
    """
    ec = ctx.client("elasticache")

    subnet_group = ctx.unique_name("sim2real-gdsv-sng-")
    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnet_group, CacheSubnetGroupDescription="sim2real datastore floor",
        SubnetIds=ctx.network().subnet_ids[:2], Tags=_LABEL,
    )
    ctx.on_cleanup(lambda: _drop_subnet_group(ec, subnet_group))

    suffix = ctx.unique_name("sim2real-gdsv-").lower()
    # Registered before any create: a wrongly accepted datastore is deleted before its primary.
    group_id = ctx.unique_name("sim2real-gdsv-rg-").lower()
    ec.create_replication_group(
        ReplicationGroupId=group_id, ReplicationGroupDescription="sim2real datastore floor",
        Engine="redis", EngineVersion=_OLD_ENGINE, CacheNodeType=_NODE, NumCacheClusters=1,
        AutomaticFailoverEnabled=False, CacheSubnetGroupName=subnet_group, Tags=_LABEL,
    )
    ctx.on_cleanup(lambda: _drop_group(ec, group_id))
    ctx.on_cleanup(lambda: _drop_datastores(ec, suffix))

    primary = _wait_for(lambda: _group(ec, group_id),
                        lambda g: g is not None and g["Status"] == "available",
                        _time_for(ctx, 1200.0), "the 4.0.10 group becoming available")
    first_member = primary["MemberClusters"][0]
    engine = ec.describe_cache_clusters(CacheClusterId=first_member)["CacheClusters"][0]
    assert engine["EngineVersion"] == _OLD_ENGINE, (
        f"the group runs engine {engine['EngineVersion']!r}, expected {_OLD_ENGINE!r}"
    )

    def create_datastore():
        return ec.create_global_replication_group(
            GlobalReplicationGroupIdSuffix=suffix, PrimaryReplicationGroupId=group_id,
            GlobalReplicationGroupDescription="sim2real datastore floor",
        )

    code, message = _refusal(create_datastore)
    expected = (
        f"Global Replication Group requires minimum {_FLOOR_ENGINE} version. "
        f"Please upgrade to {_FLOOR_ENGINE} or higher before retrying."
    )
    assert (code, message) == ("InvalidParameterValue", expected), (
        f"a {_OLD_ENGINE} primary was refused with {code!r}: {message!r}"
    )

    assert _datastores_named(ec, suffix) == [], "the refused call still left a datastore listed"
    membership = (_group(ec, group_id).get("GlobalReplicationGroupInfo") or {})
    assert membership.get("GlobalReplicationGroupId") is None, (
        f"the refused primary reads as a datastore member: {membership!r}"
    )

    ec.modify_replication_group(
        ReplicationGroupId=group_id, EngineVersion=_FLOOR_ENGINE, ApplyImmediately=True,
    )
    _wait_for(
        lambda: ec.describe_cache_clusters(CacheClusterId=first_member)["CacheClusters"][0],
        lambda c: c["EngineVersion"] == _FLOOR_ENGINE and c["CacheClusterStatus"] == "available",
        _time_for(ctx, 1500.0), "the member running 5.0.6",
    )
    _wait_for(lambda: _group(ec, group_id), lambda g: g["Status"] == "available",
              _time_for(ctx, 600.0), "the upgraded group becoming available")

    made = create_datastore()["GlobalReplicationGroup"]
    datastore_id = made["GlobalReplicationGroupId"]
    assert datastore_id.endswith(f"-{suffix}"), f"the datastore id {datastore_id!r} lacks the suffix"
    settled = _wait_for(lambda: _datastore(ec, datastore_id),
                        lambda g: g is not None and g["Status"] == "primary-only",
                        _time_for(ctx, 900.0), "the datastore holding its primary")
    members = [(m["ReplicationGroupId"], m["Role"]) for m in settled["Members"]]
    assert members == [(group_id, "PRIMARY")], f"the datastore lists members {members!r}"
    assert settled["EngineVersion"] == _FLOOR_ENGINE, (
        f"the datastore reports engine {settled['EngineVersion']!r}, expected {_FLOOR_ENGINE!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
