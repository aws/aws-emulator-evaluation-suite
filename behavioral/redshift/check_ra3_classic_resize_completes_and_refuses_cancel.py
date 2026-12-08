"""ra3-classic-resize-completes-and-refuses-cancel."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ra3-classic-resize-completes-and-refuses-cancel"
GROUP = "resize"
SERVICES = ["redshift"]

NODE_TYPE = "ra3.large"
TARGET_NODES = 2


def _code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _wait_s(ctx, cap_s: float, floor_s: float = 60.0) -> float:
    """A wait bound that fits what is left of the runner's budget, never below the floor."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 120.0))


def _poll(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; back off from 2 s to 30 s so long waits stay a few dozen calls."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"gave up after {budget_s:.0f}s waiting for {what}; last={value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _cluster_or_none(rs, cluster_id):
    try:
        return rs.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"][0]
    except ClientError as exc:
        if _code(exc) == "ClusterNotFound":
            return None
        raise


def _resize_or_none(rs, cluster_id):
    try:
        return rs.describe_resize(ClusterIdentifier=cluster_id)
    except ClientError as exc:
        if _code(exc) == "ResizeNotFound":
            return None
        raise


def _delete_cluster(ctx, rs, cluster_id) -> None:
    """Delete once the cluster is idle, then wait until it is gone; a refusal other than an
    operation still settling raises."""
    for _ in range(5):
        current = _poll(
            lambda: _cluster_or_none(rs, cluster_id),
            lambda c: c is None or c.get("ClusterStatus") == "available",
            budget_s=_wait_s(ctx, 1500.0),
            what=f"cluster {cluster_id} to be idle before delete",
        )
        if current is None:
            return
        try:
            rs.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True)
            break
        except ClientError as exc:
            if _code(exc) == "ClusterNotFound":
                return
            if _code(exc) != "InvalidClusterState":
                raise
    else:
        raise AssertionError(f"cluster {cluster_id} never accepted DeleteCluster")
    _poll(
        lambda: _cluster_or_none(rs, cluster_id),
        lambda c: c is None,
        budget_s=_wait_s(ctx, 900.0),
        what=f"cluster {cluster_id} to be deleted",
    )


def _refusal(fn):
    """(code, message) of the refusal; an accepted call fails the check with what it returned."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _resize_after_backup(rs, fn):
    """A backup the cluster is still taking refuses a resize; retry only that refusal, bounded."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            message = exc.response.get("Error", {}).get("Message", "")
            if _code(exc) != "InvalidClusterState" or "BACKUP state" not in message or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 60.0)
    raise AssertionError("unreachable")


def _snapshot_status(rs, snapshot_id):
    try:
        found = rs.describe_cluster_snapshots(SnapshotIdentifier=snapshot_id)["Snapshots"]
    except ClientError as exc:
        if _code(exc) == "ClusterSnapshotNotFound":
            return None
        raise
    return found[0]["Status"] if found else None


def _delete_snapshot(ctx, rs, cluster_id, snapshot_id) -> None:
    """Delete the manual snapshot only once no resize is using it, then wait until it is gone."""
    _poll(
        lambda: _cluster_or_none(rs, cluster_id),
        lambda c: c is None or c.get("ClusterStatus") == "available",
        budget_s=_wait_s(ctx, 1500.0),
        what=f"cluster {cluster_id} to be idle before its snapshot is deleted",
    )
    _poll(
        lambda: _snapshot_status(rs, snapshot_id),
        lambda s: s != "creating",
        budget_s=_wait_s(ctx, 900.0),
        what=f"snapshot {snapshot_id} to finish creating",
    )
    try:
        rs.delete_cluster_snapshot(SnapshotIdentifier=snapshot_id)
    except ClientError as exc:
        if _code(exc) != "ClusterSnapshotNotFound":
            raise
    _poll(
        lambda: _snapshot_status(rs, snapshot_id),
        lambda s: s is None,
        budget_s=_wait_s(ctx, 300.0),
        what=f"snapshot {snapshot_id} to be deleted",
    )


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeResize reports an RA3 classic resize's targets, CancelResize refuses to cancel it,
    and the resize still completes: SUCCEEDED, and the cluster runs on the target node count.

    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/resizing-cluster.html
    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_CancelResize.html
    """
    rs = ctx.client("redshift")
    cluster_id = ctx.unique_name("sim2real-rs-cancel-resize-")
    password = "Rz" + secrets.token_hex(10) + "7Q"

    rs.create_cluster(
        ClusterIdentifier=cluster_id,
        ClusterType="single-node",
        NodeType=NODE_TYPE,
        MasterUsername="resizeadmin",
        MasterUserPassword=password,
        DBName="resizedb",
        PubliclyAccessible=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda cid=cluster_id: _delete_cluster(ctx, rs, cid))

    created = _poll(
        lambda: _cluster_or_none(rs, cluster_id),
        lambda c: c is not None and c.get("ClusterStatus") == "available",
        budget_s=_wait_s(ctx, 1200.0),
        what=f"cluster {cluster_id} to become available",
    )
    assert created["NumberOfNodes"] == 1, f"a single-node cluster reported {created['NumberOfNodes']!r} nodes"

    # A classic resize is refused until the cluster has a recent manual snapshot.
    snapshot_id = ctx.unique_name("sim2real-rs-cancel-resize-snap-")
    rs.create_cluster_snapshot(
        SnapshotIdentifier=snapshot_id, ClusterIdentifier=cluster_id,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda sid=snapshot_id: _delete_snapshot(ctx, rs, cluster_id, sid))
    _poll(
        lambda: _snapshot_status(rs, snapshot_id),
        lambda s: s == "available",
        budget_s=_wait_s(ctx, 900.0),
        what=f"snapshot {snapshot_id} to become available",
    )

    _poll(
        lambda: _cluster_or_none(rs, cluster_id),
        lambda c: c is not None and c.get("ClusterStatus") == "available",
        budget_s=_wait_s(ctx, 600.0),
        what=f"cluster {cluster_id} to be available after its snapshot",
    )
    _resize_after_backup(rs, lambda: rs.resize_cluster(
        ClusterIdentifier=cluster_id,
        ClusterType="multi-node",
        NodeType=NODE_TYPE,
        NumberOfNodes=TARGET_NODES,
        Classic=True,
    ))

    described = _poll(
        lambda: _resize_or_none(rs, cluster_id),
        lambda r: r is not None,
        budget_s=_wait_s(ctx, 300.0),
        what=f"DescribeResize to report the resize of {cluster_id}",
    )
    assert described.get("ResizeType") == "ClassicResize", (
        f"DescribeResize ResizeType was {described.get('ResizeType')!r}, expected 'ClassicResize'"
    )
    assert described.get("TargetNodeType") == NODE_TYPE, (
        f"DescribeResize TargetNodeType was {described.get('TargetNodeType')!r}, expected {NODE_TYPE!r}"
    )
    assert described.get("TargetNumberOfNodes") == TARGET_NODES, (
        f"DescribeResize TargetNumberOfNodes was {described.get('TargetNumberOfNodes')!r}, "
        f"expected {TARGET_NODES}"
    )
    assert described.get("TargetClusterType") == "multi-node", (
        f"DescribeResize TargetClusterType was {described.get('TargetClusterType')!r}, expected 'multi-node'"
    )

    code, message = _refusal(lambda: rs.cancel_resize(ClusterIdentifier=cluster_id))
    assert code == "UnsupportedOperation", f"CancelResize on an RA3 classic resize gave {code!r}: {message!r}"
    expected = "You cannot cancel resize request for Async Classic resize."
    assert message == expected, f"CancelResize message was {message!r}, expected {expected!r}"

    settled = _poll(
        lambda: _resize_or_none(rs, cluster_id),
        lambda r: r is not None and r.get("Status") in ("SUCCEEDED", "FAILED"),
        budget_s=_wait_s(ctx, 1500.0),
        what=f"the resize of {cluster_id} to reach a terminal status",
    )
    assert settled.get("Status") == "SUCCEEDED", (
        f"the resize CancelResize refused settled at {settled.get('Status')!r}, expected 'SUCCEEDED'"
    )
    assert settled.get("TargetNumberOfNodes") == TARGET_NODES, (
        f"the finished resize reports {settled.get('TargetNumberOfNodes')!r} target nodes"
    )

    after = _poll(
        lambda: _cluster_or_none(rs, cluster_id),
        lambda c: c is not None and c.get("ClusterStatus") == "available",
        budget_s=_wait_s(ctx, 1200.0),
        what=f"cluster {cluster_id} to be available after the resize",
    )
    assert after["NumberOfNodes"] == TARGET_NODES, (
        f"after the resize the cluster has {after['NumberOfNodes']!r} nodes, expected {TARGET_NODES}"
    )
    assert after["NodeType"] == NODE_TYPE, f"node type changed to {after['NodeType']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
