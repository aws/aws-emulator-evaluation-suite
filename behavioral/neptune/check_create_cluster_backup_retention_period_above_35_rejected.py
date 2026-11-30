"""create-cluster-backup-retention-period-above-35-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-backup-retention-period-above-35-rejected"
GROUP = "negative-classes"
SERVICES = ["neptune"]

_OWNED = [{"Key": "sim2real:managed", "Value": "true"}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateDBCluster refuses a BackupRetentionPeriod of 36 with its exact message and creates
    no cluster, while the same call at the documented maximum of 35 succeeds and persists it.
    """
    neptune = ctx.client("neptune")

    group = ctx.unique_name("sim2real-net-dbsg-")
    neptune.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="subnets for one retention-limit run",
        SubnetIds=ctx.network().subnet_ids,
        Tags=_OWNED,
    )
    ctx.on_cleanup(lambda: _drop_subnet_group(neptune, group))

    def create(cluster_id, days):
        return neptune.create_db_cluster(
            DBClusterIdentifier=cluster_id,
            Engine="neptune",
            BackupRetentionPeriod=days,
            DeletionProtection=False,
            DBSubnetGroupName=group,
            Tags=_OWNED,
        )

    # One day over the documented ceiling: refused at the call, nothing provisioned.
    over_id = ctx.unique_name("sim2real-neptune-br36-")
    got = _refusal(lambda: create(over_id, 36), on_success=lambda: ctx.on_cleanup(
        lambda: _drop_cluster(ctx, neptune, over_id)))
    want = (
        "InvalidParameterValue",
        "Invalid backup retention period: 36. Retention period must be between 1 and 35.",
    )
    assert got == want, f"CreateDBCluster with 36 days: expected {want!r}, got {got!r}"
    got = _refusal(lambda: neptune.describe_db_clusters(DBClusterIdentifier=over_id))
    want = ("DBClusterNotFoundFault", f"DBCluster {over_id} not found.")
    assert got == want, f"the refused cluster must not exist: expected {want!r}, got {got!r}"

    # The ceiling itself is accepted and kept.
    max_id = ctx.unique_name("sim2real-neptune-br35-")
    create(max_id, 35)
    ctx.on_cleanup(lambda: _drop_cluster(ctx, neptune, max_id))
    cluster = _await(
        ctx, lambda: _cluster(neptune, max_id),
        lambda c: c is not None and c["Status"] == "available",
        cap_s=600.0, every_s=5.0, label=f"cluster {max_id} available",
    )
    assert cluster["BackupRetentionPeriod"] == 35, (
        f"cluster {max_id}: expected BackupRetentionPeriod 35, "
        f"got {cluster.get('BackupRetentionPeriod')!r}"
    )


def _refusal(call, on_success=None):
    """(code, message) of the ClientError call() raises; an AssertionError if it succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    if on_success is not None:
        on_success()
    raise AssertionError(f"expected a refusal, but the call returned {answer!r}")


def _cluster(neptune, cluster_id):
    """The cluster's description, or None once DescribeDBClusters reports it not found."""
    try:
        return neptune.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _drop_cluster(ctx, neptune, cluster_id):
    """Delete the cluster once it accepts a delete, then wait until it is gone, so the subnet
    group behind it is free for its own delete."""
    def attempt():
        try:
            neptune.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
            return True
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return True
            if code == "InvalidDBClusterStateFault":
                return False
            raise

    _await(ctx, attempt, bool, cap_s=900.0, every_s=30.0, label=f"cluster {cluster_id} deletable")
    _await(
        ctx, lambda: _cluster(neptune, cluster_id), lambda c: c is None,
        cap_s=1200.0, every_s=15.0, label=f"cluster {cluster_id} deleted",
    )


def _drop_subnet_group(neptune, group):
    try:
        neptune.delete_db_subnet_group(DBSubnetGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBSubnetGroupNotFoundFault":
            raise


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own cap, ended a wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _await(ctx, read, ok, *, cap_s, every_s, label):
    """Repeat read() until ok(result) and return the result; raise if the wait expires first."""
    limit = _budget_s(ctx, cap_s)
    end = time.monotonic() + limit
    while True:
        result = read()
        if ok(result):
            return result
        if time.monotonic() >= end:
            if _budget_spent(ctx):
                raise TimeoutError(f"{label}: the run budget ended first; not graded")
            raise AssertionError(f"{label}: not reached in {limit:.0f}s (latest: {result!r})")
        time.sleep(every_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
