"""cluster-snapshot-vpc-id-is-the-cluster-subnet-group-vpc."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-snapshot-vpc-id-is-the-cluster-subnet-group-vpc"
GROUP = "snapshots"
SERVICES = ['ec2', 'rds']


# ===== helpers (self-contained) =====
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)


def _poll(fn, pred, *, timeout_s, interval_s=5):
    """Poll fn() until pred(value) or the deadline; returns the last value seen."""
    deadline = time.monotonic() + timeout_s
    val = fn()
    while not pred(val):
        if time.monotonic() >= deadline:
            return val
        time.sleep(interval_s)
        val = fn()
    return val


def _cluster(rds, cluster_id):
    """DescribeDBClusters for one id, or None when it no longer exists."""
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBClusterNotFoundFault":
            return None
        raise


def _wait_cluster_available(rds, cluster_id, *, timeout_s=1500.0):
    """Poll a DB cluster to 'available' and return its describe payload."""
    cl = _poll(lambda: _cluster(rds, cluster_id),
               lambda c: c is not None and c.get("Status") == "available",
               timeout_s=timeout_s, interval_s=2)
    assert cl is not None, f"DB cluster {cluster_id} vanished while waiting for 'available'"
    assert cl["Status"] == "available", (
        f"DB cluster {cluster_id} did not reach 'available' within {timeout_s}s; "
        f"last status {cl['Status']!r}")
    return cl


def _delete_cluster(rds, cluster_id):
    """Best-effort teardown: delete a cluster with no final snapshot once its members are gone."""
    deadline = time.monotonic() + 1500.0
    while True:
        try:
            rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault" or time.monotonic() >= deadline:
                raise
            time.sleep(2)
    _poll(lambda: _cluster(rds, cluster_id), lambda c: c is None, timeout_s=1500.0, interval_s=2)


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=1500.0, interval_s=2):
    """Delete a group, retrying while a resource that is being deleted still uses it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes or time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)


def _cluster_snapshot_gone(rds, snap_id):
    """True once DescribeDBClusterSnapshots no longer finds the manual cluster snapshot."""
    try:
        rds.describe_db_cluster_snapshots(DBClusterSnapshotIdentifier=snap_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterSnapshotNotFoundFault":
            return True
        raise
    return False


def _delete_cluster_snapshot(rds, snap_id):
    """Teardown: delete a manual cluster snapshot once it leaves 'creating', then wait until gone."""
    _delete_when_released(
        lambda: rds.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=snap_id),
        ("InvalidDBClusterSnapshotStateFault",), ("DBClusterSnapshotNotFoundFault",))
    _poll(lambda: _cluster_snapshot_gone(rds, snap_id), bool, timeout_s=1500.0, interval_s=2)


def _network_db_subnet_group(ctx, client) -> str:
    """A DB subnet group over the run's shared network, deleted once nothing uses it."""
    name = ctx.unique_name("sim2real-net-dbsg-")
    client.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().subnet_ids,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )
    ctx.on_cleanup(
        lambda: _delete_when_released(
            lambda: client.delete_db_subnet_group(DBSubnetGroupName=name),
            ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
            ("DBSubnetGroupNotFoundFault",),
        )
    )
    return name
# ===== end helpers =====


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A manual DB cluster snapshot reports the VpcId of the VPC its cluster's subnet group is in.
    """
    rds = ctx.client("rds")
    group = _network_db_subnet_group(ctx, rds)
    vpc_id = rds.describe_db_subnet_groups(DBSubnetGroupName=group)["DBSubnetGroups"][0]["VpcId"]
    assert vpc_id == ctx.network().vpc_id, f"subnet group VPC {vpc_id!r}"
    cluster_id = ctx.unique_name("sim2real-behav-cl-")
    rds.create_db_cluster(DBClusterIdentifier=cluster_id, Engine="aurora-postgresql",
                          MasterUsername=_USER, MasterUserPassword=_PASS, DBSubnetGroupName=group,
                          DeletionProtection=False, Tags=_TAGS)
    ctx.on_cleanup(lambda: _delete_cluster(rds, cluster_id))
    _wait_cluster_available(rds, cluster_id)
    snap_id = ctx.unique_name("sim2real-behav-csnap-")
    rds.create_db_cluster_snapshot(DBClusterIdentifier=cluster_id, DBClusterSnapshotIdentifier=snap_id,
                                   Tags=_TAGS)
    ctx.on_cleanup(lambda: _delete_cluster_snapshot(rds, snap_id))
    snap = _poll(lambda: rds.describe_db_cluster_snapshots(DBClusterSnapshotIdentifier=snap_id)[
        "DBClusterSnapshots"][0], lambda s: s["Status"] == "available", timeout_s=1500, interval_s=2)
    assert snap["Status"] == "available", f"snapshot status {snap['Status']!r}"
    assert snap.get("VpcId") == vpc_id, (
        f"cluster snapshot VpcId is {snap.get('VpcId')!r}; the cluster lives in {vpc_id!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
