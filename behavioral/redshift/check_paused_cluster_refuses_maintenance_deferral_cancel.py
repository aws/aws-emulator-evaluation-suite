"""paused-cluster-refuses-maintenance-deferral-cancel."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "paused-cluster-refuses-maintenance-deferral-cancel"
GROUP = "error-semantics"
SERVICES = ["redshift"]

NODE_TYPE = "ra3.large"
_GONE = ("ClusterNotFound", "ClusterNotFoundFault")


def _budget(ctx, cap_s: float, floor_s: float = 60.0) -> float:
    """A wait bound inside what is left of the run, never below ``floor_s``."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 120.0))


def _cluster(rs, cluster_id: str):
    """The cluster's description, or None once it is gone."""
    try:
        return rs.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in _GONE:
            return None
        raise


def _await(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done`` holds, backing off from 2 s to 30 s."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + delay > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(30.0, delay * 1.5)


def _status(rs, cluster_id: str):
    found = _cluster(rs, cluster_id)
    return None if found is None else found["ClusterStatus"]


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_cluster(ctx, rs, cluster_id: str) -> None:
    """Delete once no operation holds the cluster, then wait until it reads not found."""
    _await(
        lambda: _status(rs, cluster_id),
        lambda s: s in (None, "available", "paused", "incompatible-network"),
        f"cluster {cluster_id} settled before delete",
        _budget(ctx, 1500.0),
    )
    for attempt in range(8):
        try:
            rs.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in _GONE:
                return
            if code != "InvalidClusterState" or attempt == 7:
                raise
            time.sleep(min(60.0, 5.0 * 2 ** attempt))
    _await(
        lambda: _status(rs, cluster_id),
        lambda s: s is None,
        f"cluster {cluster_id} deleted",
        _budget(ctx, 1200.0),
    )


def _delete_subnet_group(rs, name: str) -> None:
    try:
        rs.delete_cluster_subnet_group(ClusterSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ClusterSubnetGroupNotFoundFault",):
            raise


def _snapshot_status(rs, snapshot_id: str):
    """The manual snapshot's status, or None once it is gone."""
    try:
        snaps = rs.describe_cluster_snapshots(SnapshotIdentifier=snapshot_id)["Snapshots"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ClusterSnapshotNotFound", "ClusterSnapshotNotFoundFault"):
            return None
        raise
    return snaps[0]["Status"] if snaps else None


def _delete_snapshot(ctx, rs, snapshot_id: str) -> None:
    """Delete the manual snapshot once it has finished creating, then wait until it is gone."""
    _await(
        lambda: _snapshot_status(rs, snapshot_id),
        lambda s: s in (None, "available", "failed"),
        f"snapshot {snapshot_id} settled before delete",
        _budget(ctx, 900.0),
    )
    try:
        rs.delete_cluster_snapshot(SnapshotIdentifier=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ClusterSnapshotNotFound", "ClusterSnapshotNotFoundFault"):
            raise
    _await(
        lambda: _snapshot_status(rs, snapshot_id),
        lambda s: s is None,
        f"snapshot {snapshot_id} deleted",
        _budget(ctx, 600.0),
    )


def _pause_when_idle(ctx, rs, cluster_id: str) -> None:
    """Pause once the cluster reads idle; a refusal while it still settles is retried a few times."""
    for attempt in range(8):
        _await(
            lambda: _cluster(rs, cluster_id),
            lambda c: c is not None and c["ClusterStatus"] == "available"
            and c.get("ClusterAvailabilityStatus") == "Available",
            "cluster idle before pause", _budget(ctx, 900.0),
        )
        try:
            rs.pause_cluster(ClusterIdentifier=cluster_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidClusterState" or attempt == 7:
                raise
        time.sleep(min(60.0, 10.0 * 2 ** attempt))


def _deferral_ids(cluster) -> list:
    return sorted(
        w.get("DeferMaintenanceIdentifier") for w in cluster.get("DeferredMaintenanceWindows", [])
    )


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A paused cluster refuses to cancel its maintenance deferral as not available, and the
    deferral it accepted while available is still listed afterwards.

    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_ModifyClusterMaintenance.html
    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/managing-cluster-operations.html
    """
    rs = ctx.client("redshift")
    net = ctx.network()

    subnet_group = ctx.unique_name("sim2real-behav-rs-sn-")
    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=subnet_group,
        Description=subnet_group,
        SubnetIds=net.subnet_ids,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=subnet_group: _delete_subnet_group(rs, name))

    cluster_id = ctx.unique_name("sim2real-behav-rs-opt-")
    db_password = "Qx" + secrets.token_hex(12) + "9W"
    rs.create_cluster(
        ClusterIdentifier=cluster_id,
        ClusterType="single-node",
        NodeType=NODE_TYPE,
        MasterUsername="dbadmin",
        MasterUserPassword=db_password,
        DBName="optdb",
        PubliclyAccessible=False,
        ClusterSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[net.security_group_id],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda cid=cluster_id: _delete_cluster(ctx, rs, cid))

    _await(
        lambda: _status(rs, cluster_id), lambda s: s == "available",
        "cluster available", _budget(ctx, 1500.0),
    )

    deferred = rs.modify_cluster_maintenance(
        ClusterIdentifier=cluster_id, DeferMaintenance=True, DeferMaintenanceDuration=7,
    )["Cluster"]
    windows = _deferral_ids(deferred)
    assert len(windows) == 1 and re.fullmatch(r"dfm-[A-Za-z0-9]+", windows[0] or ""), (
        f"deferring maintenance returned DeferredMaintenanceWindows ids {windows!r}"
    )
    defer_id = windows[0]
    before = _cluster(rs, cluster_id)
    assert _deferral_ids(before) == [defer_id], (
        f"after deferring maintenance, DeferredMaintenanceWindows held {_deferral_ids(before)!r}"
    )

    # Pausing needs a recent backup, so the check takes its own manual snapshot first.
    snapshot_id = ctx.unique_name("sim2real-behav-rs-snap-")
    rs.create_cluster_snapshot(
        SnapshotIdentifier=snapshot_id, ClusterIdentifier=cluster_id,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda sid=snapshot_id: _delete_snapshot(ctx, rs, sid))
    _await(
        lambda: _snapshot_status(rs, snapshot_id), lambda s: s == "available",
        "manual snapshot available", _budget(ctx, 900.0),
    )

    _pause_when_idle(ctx, rs, cluster_id)
    _await(
        lambda: _status(rs, cluster_id), lambda s: s == "paused",
        "cluster paused", _budget(ctx, 1200.0),
    )
    paused_change = _refusal(lambda: rs.modify_cluster_maintenance(
        ClusterIdentifier=cluster_id, DeferMaintenance=False, DeferMaintenanceIdentifier=defer_id,
    ))
    after = _cluster(rs, cluster_id)

    code, message = paused_change
    head = "You can't modify the cluster maintenance for PAUSED clusters. Retry when the cluster "
    tail = " is ACTIVE."
    assert (
        code == "InvalidClusterState"
        and message.startswith(head)
        and message.endswith(tail)
        and re.fullmatch(r"[a-z][a-z0-9-]*", message[len(head):-len(tail)])
    ), f"ModifyClusterMaintenance on a paused cluster was refused with {paused_change!r}"
    assert (after["ClusterStatus"], _deferral_ids(after)) == ("paused", [defer_id]), (
        f"after the refused change the cluster read status {after['ClusterStatus']!r} and "
        f"deferrals {_deferral_ids(after)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
