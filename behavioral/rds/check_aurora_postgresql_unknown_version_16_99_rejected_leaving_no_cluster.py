"""aurora-postgresql-unknown-version-16-99-rejected-leaving-no-cluster."""

from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aurora-postgresql-unknown-version-16-99-rejected-leaving-no-cluster"
GROUP = "engine-version"
SERVICES = ["rds"]

ENGINE = "aurora-postgresql"
UNKNOWN = "16.99"
# A pinned minor version: when AWS ends standard support for Aurora PostgreSQL 16.8 it stops
# listing and creating it, and this neighbour is re-pinned to a listed 16.x minor version.
NEIGHBOUR = "16.8"


def _undo_unless_gone(undo, *not_found: str):
    """A teardown calling ``undo``; it returns on the given not-found codes and raises on others."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call, on_accept) -> tuple[str, str]:
    """``(code, message)`` of the refused ``call``; an acceptance registers its undo and raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    on_accept()
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _budget_s(ctx, cap_s: float) -> float:
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx) -> bool:
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _status_of(rds, cluster_id: str) -> str | None:
    """Status of the cluster, None when it does not describe."""
    try:
        rows = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise
    return rows[0]["Status"]


def _wait_for(ctx, rds, cluster_id: str, wanted: str | None, cap_s: float) -> None:
    """Poll until the cluster's status is ``wanted`` (None: absent) within a capped budget."""
    budget_s = _budget_s(ctx, cap_s)
    deadline = time.monotonic() + budget_s
    seen = _status_of(rds, cluster_id)
    while seen != wanted:
        if time.monotonic() > deadline:
            message = f"after {budget_s:.0f}s the cluster is {seen!r}, not {wanted!r}"
            if _budget_spent(ctx):
                raise TimeoutError(message)
            raise AssertionError(message)
        time.sleep(2)
        seen = _status_of(rds, cluster_id)


def _remove_cluster(ctx, rds, cluster_id: str, cap_s: float) -> None:
    """Wait out creation, delete without a final snapshot, and wait until the cluster is gone."""
    budget_s = _budget_s(ctx, cap_s)
    deadline = time.monotonic() + budget_s
    seen = _status_of(rds, cluster_id)
    # DeleteDBCluster refuses a cluster that is still creating.
    while seen not in (None, "available", "deleting"):
        if time.monotonic() > deadline:
            message = f"cluster held in {seen!r}; its delete was never sent"
            if _budget_spent(ctx):
                raise TimeoutError(message)
            raise AssertionError(message)
        time.sleep(2)
        seen = _status_of(rds, cluster_id)
    if seen == "available":
        _undo_unless_gone(
            lambda: rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True),
            "DBClusterNotFoundFault",
        )()
    _wait_for(ctx, rds, cluster_id, None, max(1.0, deadline - time.monotonic()))


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c5",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Unlisted aurora-postgresql 16.99 is refused InvalidParameterCombination "Cannot find version
    16.99 for aurora-postgresql" leaving no cluster; listed 16.8 under the same id reaches available
    reading 16.8, its family's default parameter group, no members and its own ARN.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraPostgreSQLReleaseNotes/AuroraPostgreSQL.Updates.html
    """
    rds = ctx.client("rds")

    unlisted = rds.describe_db_engine_versions(Engine=ENGINE, EngineVersion=UNKNOWN)[
        "DBEngineVersions"
    ]
    assert unlisted == [], (
        f"{ENGINE} {UNKNOWN} lists {[v['EngineVersion'] for v in unlisted]!r}, expected nothing"
    )
    listed = rds.describe_db_engine_versions(Engine=ENGINE, EngineVersion=NEIGHBOUR)[
        "DBEngineVersions"
    ]
    assert [v["EngineVersion"] for v in listed] == [NEIGHBOUR], (
        f"{ENGINE} {NEIGHBOUR} lists {[v['EngineVersion'] for v in listed]!r}"
    )
    entry = listed[0]
    assert (entry["Engine"], entry["MajorEngineVersion"], entry["DBParameterGroupFamily"]) == (
        ENGINE,
        "16",
        "aurora-postgresql16",
    ), (
        f"listed entry reads {entry['Engine']!r}, {entry['MajorEngineVersion']!r}, "
        f"{entry['DBParameterGroupFamily']!r}"
    )
    family = entry["DBParameterGroupFamily"]

    group = ctx.unique_name("sim2real-apg1699-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real unknown engine version refusal",
        SubnetIds=ctx.network().subnet_ids,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _undo_unless_gone(
            lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group),
            "DBSubnetGroupNotFoundFault",
        )
    )

    cluster_id = ctx.unique_name("sim2real-apg1699-")
    request = {
        "DBClusterIdentifier": cluster_id,
        "Engine": ENGINE,
        "MasterUsername": "apgowner",
        "MasterUserPassword": "Pw" + uuid.uuid4().hex,
        "DBSubnetGroupName": group,
        "BackupRetentionPeriod": 1,
        "DeletionProtection": False,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }

    refused = _refusal(
        lambda: rds.create_db_cluster(EngineVersion=UNKNOWN, **request),
        lambda: ctx.on_cleanup(
            lambda cid=cluster_id: _remove_cluster(ctx, rds, cid, 1200.0), holds_earlier=True
        ),
    )
    assert refused == (
        "InvalidParameterCombination",
        f"Cannot find version {UNKNOWN} for {ENGINE}",
    ), f"CreateDBCluster with version {UNKNOWN} answered {refused!r}"

    try:
        leftover = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"]
    except ClientError as exc:
        absent = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"the refused create left {len(leftover)} cluster(s) behind")
    assert absent == ("DBClusterNotFoundFault", f"DBCluster {cluster_id} not found."), (
        f"describing the refused cluster answered {absent!r}"
    )

    created = rds.create_db_cluster(EngineVersion=NEIGHBOUR, **request)["DBCluster"]
    ctx.on_cleanup(
        lambda cid=cluster_id: _remove_cluster(ctx, rds, cid, 1200.0), holds_earlier=True
    )
    assert (created["DBClusterIdentifier"], created["EngineVersion"]) == (cluster_id, NEIGHBOUR), (
        f"the {NEIGHBOUR} create answered version {created['EngineVersion']!r}"
    )

    _wait_for(ctx, rds, cluster_id, "available", 1200.0)
    rows = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"]
    assert [(r["Engine"], r["EngineVersion"]) for r in rows] == [(ENGINE, NEIGHBOUR)], (
        f"the accepted cluster reads {[(r['Engine'], r['EngineVersion']) for r in rows]!r}"
    )
    cluster = rows[0]
    assert cluster["DBClusterParameterGroup"] == f"default.{family}", (
        f"cluster parameter group is {cluster['DBClusterParameterGroup']!r}, "
        f"expected the default group of family {family!r}"
    )
    assert cluster["DBClusterMembers"] == [], (
        f"a cluster created with no instances lists {len(cluster['DBClusterMembers'])} member(s)"
    )
    partition = created["DBClusterArn"].split(":")[1]
    expected_arn = f"arn:{partition}:rds:{ctx.region}:{ctx.account}:cluster:{cluster_id}"
    assert cluster["DBClusterArn"] == expected_arn, (
        "cluster ARN does not name this region, account and identifier"
    )

    filtered = rds.describe_db_clusters(
        Filters=[{"Name": "db-cluster-id", "Values": [cluster_id]}]
    )["DBClusters"]
    assert [(c["DBClusterIdentifier"], c["EngineVersion"]) for c in filtered] == [
        (cluster_id, NEIGHBOUR)
    ], f"the db-cluster-id filter returned {[c['EngineVersion'] for c in filtered]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
