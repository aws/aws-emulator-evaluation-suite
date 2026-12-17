"""valkey-replication-group-without-transit-encryption-choice-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "valkey-replication-group-without-transit-encryption-choice-rejected"
GROUP = "engine-versions"
SERVICES = ["elasticache"]

_CHOSEN = "8.2"
_NODE_TYPE = "cache.t3.micro"
_UNSET_TRANSIT = (
    "You must specify a value (true or false) for the parameter TransitEncryptionEnabled."
)


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success raises, quoting what came back."""
    try:
        result = call()
    except ClientError as exc:
        return _code(exc), exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _bounded(ctx, ceiling_s: float) -> float:
    """The wait allowed now: ``ceiling_s`` or what the runner has left, whichever is shorter."""
    left = ctx.time_left()
    if left is None:
        return ceiling_s
    return max(20.0, min(ceiling_s, left - 45.0))


def _poll(read, done, *, budget_s: float, label: str):
    """Read at once, then again with a growing pause, until ``done`` holds or the budget ends."""
    stop = time.monotonic() + budget_s
    pause = 2.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() + pause > stop:
            raise AssertionError(f"{label}: not reached within {budget_s:.0f}s, last read {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _group(ec, group_id: str):
    """The replication group, or None when ElastiCache reports it absent."""
    try:
        return ec.describe_replication_groups(ReplicationGroupId=group_id)["ReplicationGroups"][0]
    except ClientError as exc:
        if _code(exc) == "ReplicationGroupNotFoundFault":
            return None
        raise


def _remove_group(ctx, ec, group_id: str) -> None:
    """Delete the group once it has settled and wait until it reads absent."""
    settled = _poll(
        lambda: _group(ec, group_id),
        lambda g: g is None or g["Status"] in ("available", "deleting", "create-failed"),
        budget_s=_bounded(ctx, 1200.0),
        label=f"replication group {group_id} settling before deletion",
    )
    if settled is None:
        return
    if settled["Status"] != "deleting":
        try:
            ec.delete_replication_group(ReplicationGroupId=group_id)
        except ClientError as exc:
            if _code(exc) != "ReplicationGroupNotFoundFault":
                raise
    _poll(
        lambda: _group(ec, group_id),
        lambda g: g is None,
        budget_s=_bounded(ctx, 1200.0),
        label=f"replication group {group_id} deletion",
    )


def _remove_subnet_group(ec, name: str) -> None:
    """Delete the subnet group; a group still held by a deleting node is retried with backoff."""
    pause = 2.0
    for attempt in range(8):
        try:
            ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
            return
        except ClientError as exc:
            if _code(exc) == "CacheSubnetGroupNotFoundFault":
                return
            if _code(exc) != "CacheSubnetGroupInUse" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 40.0)


def _valkey_versions(ec) -> list[dict]:
    rows: list[dict] = []
    for page in ec.get_paginator("describe_cache_engine_versions").paginate(Engine="valkey"):
        rows.extend(page["CacheEngineVersions"])
    return rows


@tags("axis:rejection", "cap:c4", "cap:c5", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A valkey group on listed version 8.2 is refused until TransitEncryptionEnabled is chosen;
    with it set false the same request creates a node on the version's listed family, then deletes.
    """
    ec = ctx.client("elasticache")
    tag = {"Key": "sim2real", "Value": CHECK}

    rows = _valkey_versions(ec)
    assert rows, "DescribeCacheEngineVersions with Engine valkey listed no version"
    families: dict[str, str] = {}
    for row in rows:
        assert row.get("Engine") == "valkey", f"a valkey listing carried another engine: {row!r}"
        version = row.get("EngineVersion", "")
        shaped = re.fullmatch(r"(\d+)\.\d+", version)
        assert shaped, f"valkey EngineVersion {version!r} is not <major>.<minor>"
        family = row.get("CacheParameterGroupFamily")
        assert family == f"valkey{shaped.group(1)}", (
            f"valkey {version} names family {family!r}, expected 'valkey{shaped.group(1)}'"
        )
        families[version] = family
    assert _CHOSEN in families, f"valkey {_CHOSEN} absent from the listing {sorted(families)!r}"

    net = ctx.network(private=True)
    subnet_id = net.private_subnet_ids[0]
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"subnet id shape: {subnet_id!r}"

    subnet_group = ctx.unique_name("sim2real-vktls-sng-")
    made = ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnet_group,
        CacheSubnetGroupDescription="sim2real valkey transit choice group",
        SubnetIds=[subnet_id],
        Tags=[tag],
    )["CacheSubnetGroup"]
    ctx.on_cleanup(lambda n=subnet_group: _remove_subnet_group(ec, n))
    assert made["CacheSubnetGroupName"] == subnet_group, (
        f"subnet group named {made['CacheSubnetGroupName']!r}"
    )
    assert [s["SubnetIdentifier"] for s in made["Subnets"]] == [subnet_id], (
        f"subnet group holds {made['Subnets']!r}"
    )

    group_id = ctx.unique_name("sim2real-vktls-")
    request = {
        "ReplicationGroupId": group_id,
        "ReplicationGroupDescription": "sim2real valkey transit choice",
        "Engine": "valkey",
        "EngineVersion": _CHOSEN,
        "CacheNodeType": _NODE_TYPE,
        "NumCacheClusters": 1,
        "CacheSubnetGroupName": subnet_group,
        "SecurityGroupIds": [net.security_group_id],
        "Tags": [tag],
    }
    # Registered before the refused call, so a target that wrongly accepts it still cleans up.
    ctx.on_cleanup(lambda g=group_id: _remove_group(ctx, ec, g), holds_earlier=True)
    code, message = _refusal(lambda: ec.create_replication_group(**request))
    assert code == "InvalidParameterValue", f"the unset transit choice answered {code!r}"
    assert message == _UNSET_TRANSIT, f"the unset transit choice said {message!r}"
    code, message = _refusal(lambda: ec.describe_replication_groups(ReplicationGroupId=group_id))
    assert code == "ReplicationGroupNotFoundFault", f"the refused group reads as {code!r}"
    assert message == f"ReplicationGroup {group_id} not found.", (
        f"the refused group read said {message!r}"
    )

    started = ec.create_replication_group(**request, TransitEncryptionEnabled=False)[
        "ReplicationGroup"
    ]
    assert started["ReplicationGroupId"] == group_id, (
        f"group created as {started['ReplicationGroupId']!r}"
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:elasticache:{ctx.region}:{ctx.account}:replicationgroup:{group_id}",
        started.get("ARN", ""),
    ), f"replication group ARN shape: {started.get('ARN')!r}"
    assert started["Status"] in ("creating", "available"), (
        f"the accepted create reported status {started['Status']!r}"
    )
    assert started["TransitEncryptionEnabled"] is False, (
        f"TransitEncryptionEnabled reads {started.get('TransitEncryptionEnabled')!r}"
    )
    members = started["MemberClusters"]
    assert len(members) == 1, f"one node was asked for, the group lists {members!r}"

    ready = _poll(
        lambda: _group(ec, group_id),
        lambda g: g is not None and g["Status"] in ("available", "create-failed"),
        budget_s=_bounded(ctx, 1200.0),
        label=f"replication group {group_id} becoming available",
    )
    assert ready["Status"] == "available", f"the group ended {ready['Status']!r}"
    assert ready["MemberClusters"] == members, (
        f"members moved from {members!r} to {ready['MemberClusters']!r}"
    )

    node = ec.describe_cache_clusters(CacheClusterId=members[0])["CacheClusters"][0]
    assert node["Engine"] == "valkey", f"member engine is {node['Engine']!r}"
    assert node["EngineVersion"].split(".")[:2] == _CHOSEN.split("."), (
        f"member runs {node['EngineVersion']!r}, expected the {_CHOSEN} line"
    )
    assert node["CacheNodeType"] == _NODE_TYPE, f"member node type is {node['CacheNodeType']!r}"
    assert node["CacheSubnetGroupName"] == subnet_group, (
        f"member sits in subnet group {node['CacheSubnetGroupName']!r}"
    )
    params = node["CacheParameterGroup"]["CacheParameterGroupName"]
    assert params == f"default.{families[_CHOSEN]}", (
        f"member uses parameter group {params!r}, expected default.{families[_CHOSEN]}"
    )
    described = ec.describe_cache_parameter_groups(CacheParameterGroupName=params)
    family = described["CacheParameterGroups"][0]["CacheParameterGroupFamily"]
    assert family == families[_CHOSEN], (
        f"{params} reports family {family!r}; the {_CHOSEN} listing named {families[_CHOSEN]!r}"
    )

    leaving = ec.delete_replication_group(ReplicationGroupId=group_id)["ReplicationGroup"]
    assert leaving["Status"] in ("deleting",), f"the accepted delete reported {leaving['Status']!r}"
    _poll(
        lambda: _group(ec, group_id),
        lambda g: g is None,
        budget_s=_bounded(ctx, 1200.0),
        label=f"replication group {group_id} deletion",
    )
    code, message = _refusal(lambda: ec.describe_replication_groups(ReplicationGroupId=group_id))
    assert code == "ReplicationGroupNotFoundFault", f"the deleted group reads as {code!r}"
    assert message == f"ReplicationGroup {group_id} not found.", (
        f"the deleted group read said {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
