"""cluster-mode-group-with-cluster-disabled-parameter-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-mode-group-with-cluster-disabled-parameter-group-rejected"
GROUP = "parameter-groups"
SERVICES = ["elasticache"]

_NODE_TYPE = "cache.t4g.micro"
_ENGINE_VERSION = "8.0"
_FAMILY = "valkey8"
_OLDER_FAMILY = "valkey7"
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


def _drop(fn, not_found: str):
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != not_found:
                raise
    return undo


def _user_value(ec, name: str, parameter: str) -> str | None:
    pages = ec.get_paginator("describe_cache_parameters").paginate(
        CacheParameterGroupName=name, Source="user"
    )
    for page in pages:
        for p in page["Parameters"]:
            if p["ParameterName"] == parameter:
                return p.get("ParameterValue")
    return None


def _await_user_value(ctx, ec, name: str, parameter: str, wanted: str) -> None:
    """Read the group's user-set ``parameter`` until it shows ``wanted``; raise at the deadline."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        got = _user_value(ec, name, parameter)
        if got == wanted:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{parameter} on {name!r} reads {got!r}, expected {wanted!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateReplicationGroup with cluster mode enabled refuses a parameter group whose
    cluster-enabled is no, or whose family is for an older engine, and creates nothing; once the
    matching group sets cluster-enabled to yes the identical request creates a group that uses it.
    """
    ec = ctx.client("elasticache")
    net = ctx.network()
    params = ctx.unique_name("sim2real-cmpg-").lower()
    subnet_group = ctx.unique_name("sim2real-cmpg-sn-").lower()
    group_id = ctx.unique_name("sim2real-cmpg-").lower()[:40]

    ec.create_cache_parameter_group(
        CacheParameterGroupName=params,
        CacheParameterGroupFamily=_FAMILY,
        Description="sim2real cluster mode compatibility",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop(lambda: ec.delete_cache_parameter_group(CacheParameterGroupName=params),
                         "CacheParameterGroupNotFound"))
    older = ctx.unique_name("sim2real-cmpg7-").lower()
    ec.create_cache_parameter_group(
        CacheParameterGroupName=older,
        CacheParameterGroupFamily=_OLDER_FAMILY,
        Description="sim2real engine version compatibility",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop(lambda: ec.delete_cache_parameter_group(CacheParameterGroupName=older),
                         "CacheParameterGroupNotFound"))
    ec.modify_cache_parameter_group(
        CacheParameterGroupName=older,
        ParameterNameValues=[{"ParameterName": "cluster-enabled", "ParameterValue": "yes"}],
    )
    _await_user_value(ctx, ec, older, "cluster-enabled", "yes")
    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnet_group,
        CacheSubnetGroupDescription="sim2real subnets for cluster mode compatibility",
        SubnetIds=net.subnet_ids[:2],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop(lambda: ec.delete_cache_subnet_group(CacheSubnetGroupName=subnet_group),
                         "CacheSubnetGroupNotFoundFault"))

    ec.modify_cache_parameter_group(
        CacheParameterGroupName=params,
        ParameterNameValues=[{"ParameterName": "cluster-enabled", "ParameterValue": "no"}],
    )
    _await_user_value(ctx, ec, params, "cluster-enabled", "no")

    def create(group_name=params):
        return ec.create_replication_group(
            ReplicationGroupId=group_id,
            ReplicationGroupDescription="sim2real cluster mode compatibility",
            Engine="valkey",
            EngineVersion=_ENGINE_VERSION,
            CacheNodeType=_NODE_TYPE,
            CacheParameterGroupName=group_name,
            ClusterMode="enabled",
            NumNodeGroups=1,
            ReplicasPerNodeGroup=0,
            AutomaticFailoverEnabled=True,
            TransitEncryptionEnabled=True,
            CacheSubnetGroupName=subnet_group,
            SecurityGroupIds=[net.security_group_id],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    # Registered first: a target that wrongly accepts the request still gets its group deleted.
    ctx.on_cleanup(lambda: _delete_group(ctx, ec, group_id))
    refused = _refusal(create)
    assert refused == (
        "InvalidParameterCombination", "The cluster-enabled parameter must also be set to 'yes'."
    ), (
        f"a cluster-mode create with a cluster-enabled=no parameter group gave {refused!r}"
    )
    assert _read_group(ec, group_id) is None, "the refused create must leave no replication group"

    wrong_family = _refusal(lambda: create(older))
    assert wrong_family == (
        "InvalidParameterCombination",
        f"Expected a parameter group of family {_FAMILY} but found one of family {_OLDER_FAMILY}",
    ), (
        f"a valkey {_ENGINE_VERSION} create with a {_OLDER_FAMILY} parameter group gave {wrong_family!r}"
    )
    assert _read_group(ec, group_id) is None, "a create refused for its family must leave no group"

    ec.modify_cache_parameter_group(
        CacheParameterGroupName=params,
        ParameterNameValues=[{"ParameterName": "cluster-enabled", "ParameterValue": "yes"}],
    )
    _await_user_value(ctx, ec, params, "cluster-enabled", "yes")

    created = create()["ReplicationGroup"]
    assert created["ReplicationGroupId"] == group_id, (
        f"the accepted create echoed id {created['ReplicationGroupId']!r}"
    )

    deadline = time.monotonic() + _budget(ctx, 1500.0)
    delay = 2.0
    while True:
        group = _read_group(ec, group_id)
        status = None if group is None else group["Status"]
        if status == "available":
            break
        if status == "create-failed" or time.monotonic() > deadline:
            raise AssertionError(f"the accepted group never became available; last status {status!r}")
        time.sleep(delay)
        delay = min(delay * 2, _MAX_DELAY_S)

    assert group.get("ClusterEnabled") is True, (
        f"the group should report ClusterEnabled true, got {group.get('ClusterEnabled')!r}"
    )
    assert group.get("ClusterMode") == "enabled", (
        f"the group should report ClusterMode 'enabled', got {group.get('ClusterMode')!r}"
    )
    members = group["MemberClusters"]
    assert len(members) == 1, f"one shard with no replicas should list one member, got {members!r}"
    member = ec.describe_cache_clusters(CacheClusterId=members[0])["CacheClusters"][0]
    used = member["CacheParameterGroup"]["CacheParameterGroupName"]
    assert used == params, f"the member cluster uses parameter group {used!r}, expected {params!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
