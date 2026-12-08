"""cluster-snapshot-identifier-reuse-while-live-rejected."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-snapshot-identifier-reuse-while-live-rejected"
GROUP = "snapshots"
SERVICES = ["rds"]

_DB_USER = "dbkeeper"


def _budget(ctx, default_s: float, share: float = 0.4) -> float:
    """A wait bound: ``default_s``, capped by a share of the time the runner still allows."""
    left = ctx.time_left()
    if left is None:
        return default_s
    return max(30.0, min(default_s, left * share))


def _until(probe, done, *, budget_s: float, what: str, pause_s: float = 2.0):
    """Read ``probe()`` until ``done`` holds on it; raise naming ``what`` and the last read."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = probe()
        if done(seen):
            return seen
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(pause_s)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises naming the response."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _clusters(rds, cluster_id: str) -> list[dict]:
    pages = rds.get_paginator("describe_db_clusters").paginate(
        Filters=[{"Name": "db-cluster-id", "Values": [cluster_id]}]
    )
    return [c for page in pages for c in page["DBClusters"]]


def _snapshots(rds, name: str, value: str) -> list[dict]:
    pages = rds.get_paginator("describe_db_cluster_snapshots").paginate(
        SnapshotType="manual", Filters=[{"Name": name, "Values": [value]}]
    )
    return [s for page in pages for s in page["DBClusterSnapshots"]]


def _subnet_group(ctx, rds) -> str:
    name = ctx.unique_name("sim2real-snapdup-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="snapshot reuse subnets",
        SubnetIds=ctx.network().subnet_ids,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def drop() -> None:
        for attempt in range(8):
            try:
                rds.delete_db_subnet_group(DBSubnetGroupName=name)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "DBSubnetGroupNotFoundFault":
                    return
                if code != "InvalidDBSubnetGroupStateFault" or attempt == 7:
                    raise
            time.sleep(min(30.0, 2.0 * 2**attempt))

    ctx.on_cleanup(drop)
    return name


def _drop_cluster(rds, cluster_id: str) -> None:
    try:
        rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "DBClusterNotFoundFault":
            return
        if code != "InvalidDBClusterStateFault":
            raise
    _until(lambda: _clusters(rds, cluster_id), lambda rows: rows == [],
           budget_s=900.0, what=f"cluster {cluster_id} gone", pause_s=10.0)


def _drop_snapshot(rds, snapshot_id: str) -> None:
    try:
        rds.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterSnapshotNotFoundFault":
            raise
    _until(lambda: _snapshots(rds, "db-cluster-snapshot-id", snapshot_id), lambda rows: rows == [],
           budget_s=600.0, what=f"snapshot {snapshot_id} gone", pause_s=5.0)


def _cluster_with_snapshot(ctx, rds, prefix: str) -> tuple[str, str]:
    """An available cluster of the check's own and one available manual snapshot of it."""
    group = _subnet_group(ctx, rds)
    cluster_id = ctx.unique_name(prefix + "-")
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        MasterUsername=_DB_USER,
        MasterUserPassword=secrets.token_urlsafe(18),
        DBSubnetGroupName=group,
        BackupRetentionPeriod=1,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_cluster(rds, cluster_id))
    _until(lambda: _clusters(rds, cluster_id),
           lambda rows: len(rows) == 1 and rows[0]["Status"] == "available",
           budget_s=_budget(ctx, 1200.0), what=f"cluster {cluster_id} available", pause_s=10.0)
    snapshot_id = _snapshot(ctx, rds, cluster_id, prefix + "-s1-")
    return cluster_id, snapshot_id


def _snapshot(ctx, rds, cluster_id: str, prefix: str) -> str:
    snapshot_id = ctx.unique_name(prefix)
    taken = rds.create_db_cluster_snapshot(
        DBClusterIdentifier=cluster_id,
        DBClusterSnapshotIdentifier=snapshot_id,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DBClusterSnapshot"]
    ctx.on_cleanup(lambda: _drop_snapshot(rds, snapshot_id))
    assert taken["DBClusterSnapshotIdentifier"] == snapshot_id, (
        f"CreateDBClusterSnapshot returned identifier {taken['DBClusterSnapshotIdentifier']!r}"
    )
    _until(lambda: _snapshots(rds, "db-cluster-snapshot-id", snapshot_id),
           lambda rows: len(rows) == 1 and rows[0]["Status"] == "available",
           budget_s=_budget(ctx, 900.0), what=f"snapshot {snapshot_id} available", pause_s=5.0)
    _settled(ctx, rds, cluster_id)
    return snapshot_id


def _settled(ctx, rds, cluster_id: str) -> None:
    # A cluster reports backing-up while a snapshot completes and refuses another until available.
    _until(lambda: _clusters(rds, cluster_id),
           lambda rows: len(rows) == 1 and rows[0]["Status"] == "available",
           budget_s=_budget(ctx, 900.0), what=f"cluster {cluster_id} available again", pause_s=5.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDBClusterSnapshot naming a live snapshot fails DBClusterSnapshotAlreadyExistsFault and leaves it
    as it was; once that snapshot is deleted the same identifier is accepted again.
    """
    rds = ctx.client("rds")
    cluster_id, snapshot_id = _cluster_with_snapshot(ctx, rds, "sim2real-snapdup")
    before = _snapshots(rds, "db-cluster-snapshot-id", snapshot_id)[0]

    code, message = _refusal(lambda: rds.create_db_cluster_snapshot(
        DBClusterIdentifier=cluster_id, DBClusterSnapshotIdentifier=snapshot_id,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    assert code == "DBClusterSnapshotAlreadyExistsFault", f"reusing a live snapshot identifier gave {code!r}"
    expected = f"Cannot create the cluster snapshot because one with the identifier {snapshot_id} already exists."
    assert message == expected, f"the refusal message was {message!r}, expected {expected!r}"

    under_cluster = _snapshots(rds, "db-cluster-id", cluster_id)
    assert [s["DBClusterSnapshotIdentifier"] for s in under_cluster] == [snapshot_id], (
        f"after the refused create the cluster's manual snapshots are "
        f"{[s['DBClusterSnapshotIdentifier'] for s in under_cluster]!r}"
    )
    assert under_cluster[0]["SnapshotCreateTime"] == before["SnapshotCreateTime"], (
        f"the existing snapshot's create time moved from {before['SnapshotCreateTime']!r} "
        f"to {under_cluster[0]['SnapshotCreateTime']!r}"
    )

    rds.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=snapshot_id)
    _until(lambda: _snapshots(rds, "db-cluster-snapshot-id", snapshot_id), lambda rows: rows == [],
           budget_s=_budget(ctx, 600.0), what=f"snapshot {snapshot_id} gone", pause_s=5.0)
    _settled(ctx, rds, cluster_id)
    retaken = rds.create_db_cluster_snapshot(
        DBClusterIdentifier=cluster_id, DBClusterSnapshotIdentifier=snapshot_id,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DBClusterSnapshot"]
    assert retaken["DBClusterSnapshotIdentifier"] == snapshot_id, (
        f"the freed identifier was retaken as {retaken['DBClusterSnapshotIdentifier']!r}"
    )
    again = _until(lambda: _snapshots(rds, "db-cluster-snapshot-id", snapshot_id),
                   lambda rows: len(rows) == 1 and rows[0]["Status"] == "available",
                   budget_s=_budget(ctx, 900.0), what=f"snapshot {snapshot_id} retaken", pause_s=5.0)
    assert again[0]["DBClusterIdentifier"] == cluster_id, (
        f"the retaken snapshot names cluster {again[0]['DBClusterIdentifier']!r}, expected {cluster_id!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
