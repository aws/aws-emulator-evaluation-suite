"""manual-cluster-snapshot-outlives-its-deleted-cluster."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "manual-cluster-snapshot-outlives-its-deleted-cluster"
GROUP = "snapshots"
SERVICES = ["rds"]

_DB_USER = "dbowner"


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
    name = ctx.unique_name("sim2real-snapol-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="snapshot retention subnets",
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


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a cluster keeps its manual snapshot, still listed under the deleted cluster's id; once
    the snapshot is deleted the filtered listing is empty and its identifier lookup faults.
    """
    rds = ctx.client("rds")
    group = _subnet_group(ctx, rds)
    cluster_id = ctx.unique_name("sim2real-snapol-")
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

    snapshot_id = ctx.unique_name("sim2real-snapol-snap-")
    taken = rds.create_db_cluster_snapshot(
        DBClusterIdentifier=cluster_id,
        DBClusterSnapshotIdentifier=snapshot_id,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DBClusterSnapshot"]
    ctx.on_cleanup(lambda: _drop_snapshot(rds, snapshot_id))
    snap_arn = rf"arn:aws[a-z-]*:rds:{re.escape(ctx.region)}:{ctx.account}:cluster-snapshot:{re.escape(snapshot_id)}"
    assert re.fullmatch(snap_arn, taken["DBClusterSnapshotArn"]), (
        f"CreateDBClusterSnapshot returned ARN {taken['DBClusterSnapshotArn']!r}, not the snapshot ARN shape"
    )
    _until(lambda: _snapshots(rds, "db-cluster-snapshot-id", snapshot_id),
           lambda rows: len(rows) == 1 and rows[0]["Status"] == "available",
           budget_s=_budget(ctx, 900.0), what=f"snapshot {snapshot_id} available", pause_s=5.0)

    rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    _until(lambda: _clusters(rds, cluster_id), lambda rows: rows == [],
           budget_s=_budget(ctx, 900.0), what=f"cluster {cluster_id} gone", pause_s=10.0)

    kept = _snapshots(rds, "db-cluster-id", cluster_id)
    assert [s["DBClusterSnapshotIdentifier"] for s in kept] == [snapshot_id], (
        f"after its cluster was deleted the manual snapshots listed under it were "
        f"{[s['DBClusterSnapshotIdentifier'] for s in kept]!r}, expected [{snapshot_id!r}]"
    )
    survivor = kept[0]
    assert survivor["Status"] == "available", f"the kept snapshot's status is {survivor['Status']!r}"
    assert survivor["DBClusterIdentifier"] == cluster_id, (
        f"the kept snapshot names cluster {survivor['DBClusterIdentifier']!r}, expected {cluster_id!r}"
    )
    assert survivor["SnapshotType"] == "manual", f"the kept snapshot's type is {survivor['SnapshotType']!r}"

    rds.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=snapshot_id)
    _until(lambda: _snapshots(rds, "db-cluster-id", cluster_id), lambda rows: rows == [],
           budget_s=_budget(ctx, 600.0), what=f"snapshots under {cluster_id} gone", pause_s=5.0)
    code, message = _refusal(
        lambda: rds.describe_db_cluster_snapshots(DBClusterSnapshotIdentifier=snapshot_id)
    )
    assert code == "DBClusterSnapshotNotFoundFault", f"the deleted snapshot's lookup gave {code!r}"
    expected = f"DBClusterSnapshot not found: {snapshot_id}"
    assert message == expected, f"the not-found message was {message!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
