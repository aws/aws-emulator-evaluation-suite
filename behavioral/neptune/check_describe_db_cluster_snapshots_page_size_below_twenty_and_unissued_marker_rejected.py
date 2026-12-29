"""describe-db-cluster-snapshots-page-size-below-twenty-and-unissued-marker-rejected."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-db-cluster-snapshots-page-size-below-twenty-and-unissued-marker-rejected"
GROUP = "pagination"
SERVICES = ["neptune"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _left(ctx, fallback: float = 1500.0) -> float:
    left = ctx.time_left()
    return fallback if left is None else left


def _drop_subnet_group(neptune, name: str, ctx) -> None:
    """Delete the subnet group, waiting while a cluster that is still deleting holds it."""
    deadline = time.monotonic() + max(30.0, min(900.0, _left(ctx) - 30))
    delay = 2.0
    while True:
        try:
            neptune.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code != "InvalidDBSubnetGroupStateFault" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _drop_cluster(neptune, cluster_id: str, ctx) -> None:
    """Delete the cluster without a final snapshot and wait until a describe no longer finds it."""
    deadline = time.monotonic() + max(60.0, min(1200.0, _left(ctx) - 60))
    delay = 2.0
    while True:
        try:
            neptune.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    while True:
        try:
            neptune.describe_db_clusters(DBClusterIdentifier=cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {cluster_id!r} was still present when cleanup ran out")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _available(neptune, cluster_id: str, ctx) -> dict:
    deadline = time.monotonic() + max(60.0, min(1200.0, _left(ctx) - 400))
    last = None
    while True:
        last = neptune.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
        if last["Status"] == "available":
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster never became available; last status {last['Status']!r}")
        time.sleep(2)


def _drop_snapshot(neptune, snap_id: str, ctx) -> None:
    """Delete the manual snapshot, waiting while it is still being taken, then until it is gone."""
    deadline = time.monotonic() + max(60.0, min(900.0, _left(ctx) - 60))
    delay = 2.0
    while True:
        try:
            neptune.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=snap_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterSnapshotNotFoundFault":
                return
            if code != "InvalidDBClusterSnapshotStateFault" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    while True:
        try:
            neptune.describe_db_cluster_snapshots(DBClusterSnapshotIdentifier=snap_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBClusterSnapshotNotFoundFault":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"snapshot {snap_id!r} was still present when cleanup ran out")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _snapshot_ready(neptune, snap_id: str, ctx) -> dict:
    deadline = time.monotonic() + max(60.0, min(1200.0, _left(ctx) - 500))
    while True:
        snap = neptune.describe_db_cluster_snapshots(DBClusterSnapshotIdentifier=snap_id)[
            "DBClusterSnapshots"
        ][0]
        if snap["Status"] == "available":
            return snap
        if time.monotonic() > deadline:
            raise AssertionError(f"snapshot never became available; last status {snap['Status']!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeDBClusterSnapshots refuses a MaxRecords of 19 and a Marker no earlier page issued,
    while the same cluster-scoped listing at MaxRecords 20 returns the one manual snapshot, no Marker.
    """
    neptune = ctx.client("neptune")
    net = ctx.network()

    group = ctx.unique_name("sim2real-np-sp-sng-").lower()
    neptune.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real snapshot paging subnets",
        SubnetIds=net.subnet_ids,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda g=group: _drop_subnet_group(neptune, g, ctx))

    cluster_id = ctx.unique_name("sim2real-np-sp-").lower()
    neptune.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="neptune",
        DBSubnetGroupName=group,
        DeletionProtection=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda c=cluster_id: _drop_cluster(neptune, c, ctx))
    _available(neptune, cluster_id, ctx)

    snap_id = f"{cluster_id}-snap"
    neptune.create_db_cluster_snapshot(
        DBClusterSnapshotIdentifier=snap_id,
        DBClusterIdentifier=cluster_id,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda s=snap_id: _drop_snapshot(neptune, s, ctx))
    _snapshot_ready(neptune, snap_id, ctx)

    scope = {"DBClusterIdentifier": cluster_id, "SnapshotType": "manual"}
    page = neptune.describe_db_cluster_snapshots(MaxRecords=20, **scope)
    ids = [x["DBClusterSnapshotIdentifier"] for x in page["DBClusterSnapshots"]]
    assert ids == [snap_id], f"MaxRecords=20 scoped to the cluster listed {ids!r}"
    assert "Marker" not in page, f"a single-item page carried a Marker: {page.get('Marker')!r}"

    small = _refusal(lambda: neptune.describe_db_cluster_snapshots(MaxRecords=19, **scope))
    assert small == (
        "InvalidParameterValue",
        "Invalid value 19 for MaxRecords. Must be between 20 and 100.",
    ), f"MaxRecords=19 was answered {small!r}"

    text = "sim2real-unissued-page"
    unissued = base64.b64encode(text.encode()).decode()
    stray = _refusal(lambda: neptune.describe_db_cluster_snapshots(Marker=unissued, **scope))
    assert stray == (
        "InvalidParameterValue",
        f"Invalid marker: {text}. Please use the marker returned from the prior request "
        "or omit the marker parameter.",
    ), f"a Marker no page issued was answered {stray!r}"

    again = neptune.describe_db_cluster_snapshots(MaxRecords=20, **scope)
    again_ids = [x["DBClusterSnapshotIdentifier"] for x in again["DBClusterSnapshots"]]
    assert again_ids == [snap_id], f"the listing at MaxRecords=20 then returned {again_ids!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
