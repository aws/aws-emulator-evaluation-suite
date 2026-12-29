"""cluster-deletion-protection-toggle-lands-without-apply-immediately."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-deletion-protection-toggle-lands-without-apply-immediately"
GROUP = "cluster-settings"
SERVICES = ["rds"]

PROTECTED_DELETE = (
    "InvalidParameterCombination",
    "Cannot delete protected Cluster, please disable deletion protection and try again.",
)


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn()`` gets; a call that goes through fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, expected a refusal: {out!r}")


def _until(ctx, read, done, what: str, cap_s: float = 1500.0, margin_s: float = 120.0):
    """Poll ``read()`` until ``done(value)``; backs off from 2 s to 20 s, raises at the deadline."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - margin_s))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {cap:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _cluster(rds, cluster_id: str):
    return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]


def _gone(rds, cluster_id: str) -> bool:
    try:
        rds.describe_db_clusters(DBClusterIdentifier=cluster_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return True
        raise
    return False


def _drop_cluster(ctx, rds, cluster_id: str):
    """Lift protection if it is on, delete the cluster and wait until it is gone."""

    def undo() -> None:
        try:
            if _cluster(rds, cluster_id).get("DeletionProtection"):
                rds.modify_db_cluster(
                    DBClusterIdentifier=cluster_id, DeletionProtection=False,
                    ApplyImmediately=True,
                )
            rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
                raise
        _until(ctx, lambda: _gone(rds, cluster_id), bool, f"cluster {cluster_id} deleted", 600.0, 20.0)

    return undo


def _drop_group(rds, name: str):
    def undo() -> None:
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBSubnetGroupNotFoundFault":
                raise

    return undo


@tags("axis:happy-path", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Turning deletion protection on or off with ApplyImmediately=false takes effect at once:
    nothing waits for the maintenance window, so DeleteDBCluster is refused
    (InvalidParameterCombination) straight after it is turned on and succeeds after it is off.
    """
    rds = ctx.client("rds")
    cluster_id = ctx.unique_name("sim2real-dpt-").lower()
    group = ctx.unique_name("sim2real-dpt-sng-").lower()

    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real subnet group for a protection toggle",
        SubnetIds=ctx.network().subnet_ids[:2],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_group(rds, group))

    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        MasterUsername="appowner",
        MasterUserPassword=secrets.token_hex(16),
        DBSubnetGroupName=group,
        BackupRetentionPeriod=1,
        DeletionProtection=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_cluster(ctx, rds, cluster_id), holds_earlier=True)

    ready = _until(ctx, lambda: _cluster(rds, cluster_id),
                   lambda c: c["Status"] == "available", "cluster available")
    assert ready["DeletionProtection"] is False, (
        f"a cluster created unprotected reads DeletionProtection={ready['DeletionProtection']!r}"
    )

    on = rds.modify_db_cluster(
        DBClusterIdentifier=cluster_id, DeletionProtection=True, ApplyImmediately=False
    )["DBCluster"]
    assert on["DeletionProtection"] is True, (
        f"the modify answer reads DeletionProtection={on['DeletionProtection']!r}, expected True"
    )
    pending = on.get("PendingModifiedValues", {})
    assert "DeletionProtection" not in pending, (
        f"the protection change was deferred as a pending value: {pending!r}"
    )

    read_on = _cluster(rds, cluster_id)
    assert read_on["DeletionProtection"] is True, (
        f"DescribeDBClusters after enabling reads {read_on['DeletionProtection']!r}"
    )
    refused = _refusal(
        lambda: rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    )
    assert refused == PROTECTED_DELETE, f"deleting the protected cluster gave {refused!r}"
    survivor = _cluster(rds, cluster_id)
    assert survivor["Status"] != "deleting", (
        f"the refused delete still moved the cluster to {survivor['Status']!r}"
    )

    off = rds.modify_db_cluster(
        DBClusterIdentifier=cluster_id, DeletionProtection=False, ApplyImmediately=False
    )["DBCluster"]
    assert off["DeletionProtection"] is False, (
        f"the second modify answer reads DeletionProtection={off['DeletionProtection']!r}"
    )
    _until(ctx, lambda: _cluster(rds, cluster_id),
           lambda c: c["Status"] == "available", "cluster available after the toggles")

    deleted = rds.delete_db_cluster(
        DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True
    )["DBCluster"]
    assert deleted["DBClusterIdentifier"] == cluster_id, (
        f"the delete answered for {deleted['DBClusterIdentifier']!r}, not the check's cluster"
    )
    _until(ctx, lambda: _gone(rds, cluster_id), bool, "cluster deleted", 900.0, 30.0)
    after = _refusal(
        lambda: rds.modify_db_cluster(DBClusterIdentifier=cluster_id, DeletionProtection=True)
    )
    assert after == ("DBClusterNotFoundFault", "DBCluster not found"), (
        f"modifying the deleted cluster gave {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
