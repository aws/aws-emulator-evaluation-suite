"""serverless-v2-capacity-change-ignores-deferred-apply."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "serverless-v2-capacity-change-ignores-deferred-apply"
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
                f"cluster never settled: status {cluster['Status']!r}, scaling "
                f"{cluster.get('ServerlessV2ScalingConfiguration')!r}, pending "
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
    """With ApplyImmediately=False, a Serverless v2 capacity range change still takes effect at once
    instead of waiting in PendingModifiedValues for the cluster's maintenance window.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Aurora.Modifying.html
    """
    rds = ctx.client("rds")
    group = ctx.unique_name("sim2real-acusg-")
    cluster_id = ctx.unique_name("sim2real-acu-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    narrow = {"MinCapacity": 0.5, "MaxCapacity": 1.0}
    wider = {"MinCapacity": 1.0, "MaxCapacity": 2.0}

    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real capacity scheduling",
        SubnetIds=ctx.network().subnet_ids,
        Tags=tag,
    )
    ctx.on_cleanup(lambda: _drop_subnet_group(rds, group))

    window = _distant_window()
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        MasterUsername="acuowner",
        MasterUserPassword=ctx.unique_name("Pw"),
        DBSubnetGroupName=group,
        ServerlessV2ScalingConfiguration=narrow,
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
    first = {k: start.get("ServerlessV2ScalingConfiguration", {}).get(k) for k in narrow}
    assert first == narrow, f"created range read back as {first!r}, sent {narrow!r}"

    rds.modify_db_cluster(
        DBClusterIdentifier=cluster_id,
        ServerlessV2ScalingConfiguration=wider,
        ApplyImmediately=False,
    )

    def _applied(cluster: dict) -> bool:
        scaling = cluster.get("ServerlessV2ScalingConfiguration", {})
        return {k: scaling.get(k) for k in wider} == wider

    after = _wait_cluster(ctx, rds, cluster_id, _applied)
    pending = after.get("PendingModifiedValues", {})
    assert not any("Capacity" in k or "Scaling" in k for k in pending), (
        f"the capacity change was also left pending for the window: {pending!r}"
    )
    assert after["PreferredMaintenanceWindow"] == window, (
        f"the window moved to {after['PreferredMaintenanceWindow']!r} while capacity changed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
