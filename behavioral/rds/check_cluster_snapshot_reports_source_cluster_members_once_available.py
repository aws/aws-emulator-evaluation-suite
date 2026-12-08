"""cluster-snapshot-reports-source-cluster-members-once-available."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-snapshot-reports-source-cluster-members-once-available"
GROUP = "cluster_snapshots"
SERVICES = ["rds"]

_ENGINE = "aurora-postgresql"


def _guarded(undo, *gone_codes: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _refusal(fn):
    """(code, message) of the refusal ``fn`` draws; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _template(refusal, identifier: str):
    """The refusal with this run's identifier masked, so the message grades as a fixed template."""
    code, message = refusal
    return code, (message or "").replace(identifier, "<identifier>")


def _wait_for(read, done, what: str, ctx, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raises naming the last value on timeout."""
    left = ctx.time_left()
    if left is not None:
        budget_s = min(budget_s, max(left - 120, 30))
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _cluster(rds, cluster_id):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _snapshot(rds, snap_id):
    try:
        found = rds.describe_db_cluster_snapshots(DBClusterSnapshotIdentifier=snap_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterSnapshotNotFoundFault":
            return None
        raise
    return found["DBClusterSnapshots"][0]


def _drop_cluster(ctx, rds, cluster_id):
    """Delete the cluster without a final snapshot and wait until it is gone."""
    try:
        rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return
        raise
    _wait_for(lambda: _cluster(rds, cluster_id), lambda c: c is None,
              f"cluster {cluster_id} deleted", ctx, 900)


def _drop_snapshot(ctx, rds, snap_id):
    """Wait out a creating snapshot, delete it and wait until it is gone."""
    current = _wait_for(lambda: _snapshot(rds, snap_id),
                        lambda s: s is None or s["Status"] != "creating",
                        f"snapshot {snap_id} settled", ctx, 600)
    if current is None:
        return
    _guarded(lambda: rds.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=snap_id),
             "DBClusterSnapshotNotFoundFault")()
    _wait_for(lambda: _snapshot(rds, snap_id), lambda s: s is None,
              f"snapshot {snap_id} deleted", ctx, 300)


def _creating_snapshots(rds, cluster_id):
    """Identifiers of the cluster's snapshots, automated included, still in creating."""
    out = []
    for page in rds.get_paginator("describe_db_cluster_snapshots").paginate(
        DBClusterIdentifier=cluster_id
    ):
        out.extend(s["DBClusterSnapshotIdentifier"] for s in page["DBClusterSnapshots"]
                   if s["Status"] == "creating")
    return out


def _take_snapshot(ctx, rds, cluster_id, snap_id, snap_tags):
    """CreateDBClusterSnapshot, retried while the cluster briefly leaves the available state."""
    for attempt in range(8):
        _wait_for(lambda: _cluster(rds, cluster_id),
                  lambda c: c is not None and c["Status"] == "available",
                  f"cluster {cluster_id} available", ctx, 1200)
        _wait_for(lambda: _creating_snapshots(rds, cluster_id), lambda busy: busy == [],
                  f"snapshots of cluster {cluster_id} finished", ctx, 900)
        try:
            return rds.create_db_cluster_snapshot(
                DBClusterSnapshotIdentifier=snap_id, DBClusterIdentifier=cluster_id,
                Tags=snap_tags,
            )["DBClusterSnapshot"]
        except ClientError as exc:
            retryable = ("InvalidDBClusterStateFault", "InvalidDBClusterSnapshotStateFault")
            if exc.response["Error"]["Code"] not in retryable or attempt == 7:
                raise
        # poll-interval: back off before re-reading a cluster that just refused a snapshot
        time.sleep(min(3 * 2 ** attempt, 60))
    raise AssertionError("unreachable: the snapshot loop either returns or raises")


def _manual_snapshot_ids(rds, **selector):
    ids = []
    for page in rds.get_paginator("describe_db_cluster_snapshots").paginate(
        SnapshotType="manual", **selector
    ):
        ids.extend(s["DBClusterSnapshotIdentifier"] for s in page["DBClusterSnapshots"])
    return ids


@tags("axis:happy-path", "cap:c4", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A manual cluster snapshot becomes available and reports the identifiers, tags, engine,
    user, VPC and resource id of the cluster it was taken from; once deleted it is not found.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/USER_CreateSnapshotCluster.html
    """
    rds = ctx.client("rds")
    net = ctx.network()
    assert len(net.subnet_ids) >= 2, f"need two subnets in two zones, network has {net!r}"

    group = ctx.unique_name("sim2real-csnap-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real cluster snapshot subnets",
        SubnetIds=list(net.subnet_ids[:2]),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_guarded(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group),
                            "DBSubnetGroupNotFoundFault"))

    cluster_id = ctx.unique_name("sim2real-csnap-src-")
    db_user = "snapowner"
    created = rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine=_ENGINE,
        MasterUsername=db_user,
        MasterUserPassword="Sx9" + secrets.token_hex(12),
        BackupRetentionPeriod=1,
        DBSubnetGroupName=group,
        DeletionProtection=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DBCluster"]
    ctx.on_cleanup(lambda: _drop_cluster(ctx, rds, cluster_id))
    assert re.fullmatch(r"cluster-[A-Z0-9]+", created["DbClusterResourceId"]), (
        f"DbClusterResourceId has an unexpected shape: {created['DbClusterResourceId']!r}"
    )

    cluster = _wait_for(lambda: _cluster(rds, cluster_id),
                        lambda c: c is not None and c["Status"] == "available",
                        f"cluster {cluster_id} available", ctx, 1200)

    snap_id = ctx.unique_name("sim2real-csnap-man-")
    snap_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": "snapshot-role", "Value": "baseline"}]
    started = _take_snapshot(ctx, rds, cluster_id, snap_id, snap_tags)
    ctx.on_cleanup(lambda: _drop_snapshot(ctx, rds, snap_id))
    arn = started["DBClusterSnapshotArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:rds:{re.escape(ctx.region)}:{ctx.account}:cluster-snapshot:{re.escape(snap_id)}",
        arn,
    ), f"DBClusterSnapshotArn has an unexpected shape: {arn!r}"
    assert started["Status"] in ("creating", "available"), (
        f"a new cluster snapshot started in status {started['Status']!r}"
    )

    snap = _wait_for(lambda: _snapshot(rds, snap_id),
                     lambda s: s is not None and s["Status"] == "available",
                     f"snapshot {snap_id} available", ctx, 900)

    expected = {
        "DBClusterSnapshotIdentifier": snap_id,
        "DBClusterIdentifier": cluster_id,
        "DBClusterSnapshotArn": arn,
        "SnapshotType": "manual",
        "Engine": _ENGINE,
        "EngineVersion": cluster["EngineVersion"],
        "MasterUsername": db_user,
        "VpcId": net.vpc_id,
        "DbClusterResourceId": cluster["DbClusterResourceId"],
        "StorageEncrypted": cluster["StorageEncrypted"],
        "PercentProgress": 100,
    }
    observed = {k: snap.get(k) for k in expected}
    assert observed == expected, f"the available snapshot reports {observed!r}, expected {expected!r}"
    assert snap["ClusterCreateTime"] == cluster["ClusterCreateTime"], (
        f"snapshot ClusterCreateTime {snap['ClusterCreateTime']!r} differs from the cluster's "
        f"{cluster['ClusterCreateTime']!r}"
    )

    want_tags = {(t["Key"], t["Value"]) for t in snap_tags}
    listed = {(t["Key"], t["Value"])
              for t in rds.list_tags_for_resource(ResourceName=arn)["TagList"]}
    assert listed == want_tags, f"ListTagsForResource on the snapshot gave {sorted(listed)!r}"
    described_tags = {(t["Key"], t["Value"]) for t in snap.get("TagList", [])}
    assert described_tags == want_tags, f"the described snapshot carries tags {sorted(described_tags)!r}"

    by_cluster = _manual_snapshot_ids(rds, DBClusterIdentifier=cluster_id)
    assert by_cluster == [snap_id], f"manual snapshots of the cluster listed as {by_cluster!r}"
    by_resource = _manual_snapshot_ids(rds, DbClusterResourceId=cluster["DbClusterResourceId"])
    assert by_resource == [snap_id], f"manual snapshots of the cluster resource id: {by_resource!r}"

    rds.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=snap_id)
    _wait_for(lambda: _snapshot(rds, snap_id), lambda s: s is None,
              f"snapshot {snap_id} deleted", ctx, 300)
    got = _template(_refusal(
        lambda: rds.describe_db_cluster_snapshots(DBClusterSnapshotIdentifier=snap_id)), snap_id)
    assert got == ("DBClusterSnapshotNotFoundFault", "DBClusterSnapshot not found: <identifier>"), (
        f"describing the deleted snapshot gave {got!r}"
    )
    got = _template(_refusal(
        lambda: rds.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=snap_id)), snap_id)
    assert got == ("DBClusterSnapshotNotFoundFault", "DBClusterSnapshot not found: <identifier>"), (
        f"deleting the deleted snapshot again gave {got!r}"
    )
    remaining = _manual_snapshot_ids(rds, DBClusterIdentifier=cluster_id)
    assert remaining == [], f"the cluster still lists manual snapshots {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
