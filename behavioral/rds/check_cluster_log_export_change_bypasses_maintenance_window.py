"""cluster-log-export-change-bypasses-maintenance-window."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-log-export-change-bypasses-maintenance-window"
GROUP = "modification-scheduling"
SERVICES = ["rds"]

_DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _distant_window() -> str:
    """A 30-minute maintenance window three days from now, so none opens while the check runs."""
    day = _DAYS[(datetime.datetime.now(datetime.timezone.utc).weekday() + 3) % 7]
    return f"{day}:03:00-{day}:03:30"


def _cluster(rds, cluster_id: str) -> dict:
    return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]


def _wait_cluster(ctx, rds, cluster_id: str, settled) -> dict:
    """Poll the cluster until it is available and ``settled(cluster)`` holds; raise at the deadline."""
    left = ctx.time_left()
    deadline = time.monotonic() + (900.0 if left is None else max(30.0, min(900.0, left - 300.0)))
    delay = 2.0
    while True:
        cluster = _cluster(rds, cluster_id)
        if cluster["Status"] == "available" and settled(cluster):
            return cluster
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"cluster never settled: status {cluster['Status']!r}, exports "
                f"{cluster.get('EnabledCloudwatchLogsExports')!r}, pending "
                f"{cluster.get('PendingModifiedValues')!r}"
            )
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _drop_cluster(rds, cluster_id: str) -> None:
    """Delete the cluster with no final snapshot and wait until DescribeDBClusters no longer finds it."""
    try:
        rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
    deadline = time.monotonic() + 900.0
    delay = 2.0
    while time.monotonic() < deadline:
        try:
            _cluster(rds, cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
                return
            raise
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)
    raise AssertionError(f"cluster {cluster_id} still present 900 s after its delete")


def _drop_subnet_group(rds, name: str) -> None:
    """Delete the subnet group, waiting out a cluster that still releases it."""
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
        time.sleep(min(2.0 * 2**attempt, 60.0))


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With ApplyImmediately=False, a cluster's log export change still takes effect at once rather
    than waiting in PendingModifiedValues for the maintenance window; turning it off does too.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Aurora.Modifying.html
    """
    rds = ctx.client("rds")
    group = ctx.unique_name("sim2real-lxsg-")
    cluster_id = ctx.unique_name("sim2real-lx-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real log export scheduling",
        SubnetIds=ctx.network().subnet_ids,
        Tags=tag,
    )
    ctx.on_cleanup(lambda: _drop_subnet_group(rds, group))

    window = _distant_window()
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        MasterUsername="logowner",
        MasterUserPassword=ctx.unique_name("Pw"),
        DBSubnetGroupName=group,
        PreferredMaintenanceWindow=window,
        PreferredBackupWindow="10:00-10:30",
        BackupRetentionPeriod=1,
        Tags=tag,
    )
    ctx.on_cleanup(lambda: _drop_cluster(rds, cluster_id))

    start = _wait_cluster(ctx, rds, cluster_id, lambda c: True)
    assert start["PreferredMaintenanceWindow"] == window, (
        f"maintenance window read back as {start['PreferredMaintenanceWindow']!r}, sent {window!r}"
    )
    assert not start.get("EnabledCloudwatchLogsExports"), (
        f"a new cluster exported {start.get('EnabledCloudwatchLogsExports')!r} before any was enabled"
    )

    rds.modify_db_cluster(
        DBClusterIdentifier=cluster_id,
        CloudwatchLogsExportConfiguration={"EnableLogTypes": ["postgresql"]},
        ApplyImmediately=False,
    )
    on = _wait_cluster(
        ctx, rds, cluster_id, lambda c: c.get("EnabledCloudwatchLogsExports") == ["postgresql"]
    )
    pending = on.get("PendingModifiedValues", {})
    assert "PendingCloudwatchLogsExports" not in pending, (
        f"the enabled log export was also left pending for the window: {pending!r}"
    )

    rds.modify_db_cluster(
        DBClusterIdentifier=cluster_id,
        CloudwatchLogsExportConfiguration={"DisableLogTypes": ["postgresql"]},
        ApplyImmediately=False,
    )
    off = _wait_cluster(ctx, rds, cluster_id, lambda c: not c.get("EnabledCloudwatchLogsExports"))
    pending = off.get("PendingModifiedValues", {})
    assert "PendingCloudwatchLogsExports" not in pending, (
        f"the disabled log export was left pending for the window: {pending!r}"
    )
    assert off["PreferredMaintenanceWindow"] == window, (
        f"the window moved to {off['PreferredMaintenanceWindow']!r} while exports changed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
