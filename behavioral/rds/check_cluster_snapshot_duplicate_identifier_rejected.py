"""cluster-snapshot-duplicate-identifier-rejected."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-snapshot-duplicate-identifier-rejected"
GROUP = "cluster_snapshots"
SERVICES = ["rds"]


def _swallow_gone(undo, *gone_codes: str):
    """A teardown that treats only ``gone_codes`` as already deleted and raises on anything else."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refused(fn):
    """(code, message) of the refusal ``fn`` draws; raises when the call is accepted."""
    try:
        accepted = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {accepted!r}")


def _template(refusal, identifier: str):
    """The refusal with this run's identifier masked, so the message grades as a fixed template."""
    code, message = refusal
    return code, (message or "").replace(identifier, "<identifier>")


def _until(ctx, read, ok, label: str, limit_s: float):
    """Read until ``ok(value)`` holds, backing off from 2 s; raise on timeout quoting the last read."""
    left = ctx.time_left()
    if left is not None:
        limit_s = min(limit_s, max(left - 120, 30))
    stop = time.monotonic() + limit_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"timed out after {limit_s:.0f}s waiting for {label}; saw {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _describe_cluster(rds, ident):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
    return None


def _describe_snapshot(rds, ident):
    try:
        return rds.describe_db_cluster_snapshots(
            DBClusterSnapshotIdentifier=ident
        )["DBClusterSnapshots"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterSnapshotNotFoundFault":
            raise
    return None


def _remove_cluster(ctx, rds, ident):
    try:
        rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
    _until(ctx, lambda: _describe_cluster(rds, ident), lambda c: c is None,
           f"cluster {ident} to be gone", 900)


def _remove_snapshot(ctx, rds, ident):
    """Let a creating snapshot finish, then delete it and wait for not-found."""
    seen = _until(ctx, lambda: _describe_snapshot(rds, ident),
                  lambda s: s is None or s["Status"] != "creating",
                  f"snapshot {ident} to leave creating", 600)
    if seen is None:
        return
    _swallow_gone(lambda: rds.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=ident),
                  "DBClusterSnapshotNotFoundFault")()
    _until(ctx, lambda: _describe_snapshot(rds, ident), lambda s: s is None,
           f"snapshot {ident} to be gone", 300)


def _busy_snapshots(rds, cluster_id):
    """Snapshots of the cluster, automated ones included, that are still being taken."""
    busy = []
    for page in rds.get_paginator("describe_db_cluster_snapshots").paginate(
        DBClusterIdentifier=cluster_id
    ):
        busy.extend(s["DBClusterSnapshotIdentifier"] for s in page["DBClusterSnapshots"]
                    if s["Status"] == "creating")
    return busy


def _available(ctx, rds, cluster_id):
    """Wait until the cluster is available and none of its snapshots is still being taken."""
    _until(ctx, lambda: _describe_cluster(rds, cluster_id),
           lambda c: c is not None and c["Status"] == "available",
           f"cluster {cluster_id} to be available", 1200)
    _until(ctx, lambda: _busy_snapshots(rds, cluster_id), lambda busy: busy == [],
           f"snapshots of cluster {cluster_id} to finish", 900)


def _snap(ctx, rds, cluster_id, ident, generation):
    """Create a tagged manual snapshot, retried while the cluster briefly leaves available."""
    for attempt in range(8):
        _available(ctx, rds, cluster_id)
        try:
            return rds.create_db_cluster_snapshot(
                DBClusterSnapshotIdentifier=ident, DBClusterIdentifier=cluster_id,
                Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "generation", "Value": generation}],
            )["DBClusterSnapshot"]
        except ClientError as exc:
            busy = ("InvalidDBClusterStateFault", "InvalidDBClusterSnapshotStateFault")
            if exc.response["Error"]["Code"] not in busy or attempt == 7:
                raise
        # poll-interval: back off before re-reading a cluster that just refused a snapshot
        time.sleep(min(3 * 2 ** attempt, 60))
    raise AssertionError("unreachable: the snapshot loop either returns or raises")


def _manual_ids(rds, cluster_id):
    out = set()
    for page in rds.get_paginator("describe_db_cluster_snapshots").paginate(
        DBClusterIdentifier=cluster_id, SnapshotType="manual"
    ):
        out.update(s["DBClusterSnapshotIdentifier"] for s in page["DBClusterSnapshots"])
    return out


def _tag_pairs(rds, arn):
    return {(t["Key"], t["Value"]) for t in rds.list_tags_for_resource(ResourceName=arn)["TagList"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second cluster snapshot under an identifier already in use is refused and leaves the first
    snapshot as it was; a fresh identifier succeeds, and the freed identifier is accepted again.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBClusterSnapshot.html
    """
    rds = ctx.client("rds")
    vpc = ctx.network()
    assert len(vpc.subnet_ids) >= 2, f"two subnets are needed, the network offers {vpc!r}"

    subnets = ctx.unique_name("sim2real-csdup-net-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnets,
        DBSubnetGroupDescription="sim2real duplicate snapshot identifier",
        SubnetIds=list(vpc.subnet_ids[:2]),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_swallow_gone(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnets),
                                 "DBSubnetGroupNotFoundFault"))

    cluster_id = ctx.unique_name("sim2real-csdup-db-")
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-mysql",
        MasterUsername="csdupuser",
        MasterUserPassword="Kq4" + secrets.token_hex(12),
        BackupRetentionPeriod=1,
        DBSubnetGroupName=subnets,
        DeletionProtection=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_cluster(ctx, rds, cluster_id))
    taken = ctx.unique_name("sim2real-csdup-one-")
    first = _snap(ctx, rds, cluster_id, taken, "first")
    ctx.on_cleanup(lambda: _remove_snapshot(ctx, rds, taken))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:rds:{re.escape(ctx.region)}:\d{{12}}:cluster-snapshot:{re.escape(taken)}",
        first["DBClusterSnapshotArn"],
    ), f"DBClusterSnapshotArn has an unexpected shape: {first['DBClusterSnapshotArn']!r}"
    original = _until(ctx, lambda: _describe_snapshot(rds, taken),
                      lambda s: s is not None and s["Status"] == "available",
                      f"snapshot {taken} to be available", 900)

    _available(ctx, rds, cluster_id)
    # The refused call reuses the identifier with different tags, so a silent overwrite shows.
    got = _template(_refused(lambda: rds.create_db_cluster_snapshot(
        DBClusterSnapshotIdentifier=taken, DBClusterIdentifier=cluster_id,
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "generation", "Value": "second"}],
    )), taken)
    assert got == (
        "DBClusterSnapshotAlreadyExistsFault",
        "Cannot create the cluster snapshot because one with the identifier <identifier> already exists.",
    ), f"reusing a snapshot identifier drew {got!r}"

    after = _describe_snapshot(rds, taken)
    assert after is not None, f"snapshot {taken} vanished after the refused create"
    kept = {k: after.get(k) for k in ("SnapshotCreateTime", "DBClusterSnapshotArn", "Status")}
    want = {k: original.get(k) for k in ("SnapshotCreateTime", "DBClusterSnapshotArn", "Status")}
    assert kept == want, f"the refused create changed the snapshot: {kept!r} != {want!r}"
    tags_now = _tag_pairs(rds, first["DBClusterSnapshotArn"])
    assert ("generation", "first") in tags_now and ("generation", "second") not in tags_now, (
        f"the refused create's tags reached the snapshot: {sorted(tags_now)!r}"
    )
    assert _manual_ids(rds, cluster_id) == {taken}, (
        f"after the refusal the cluster lists {sorted(_manual_ids(rds, cluster_id))!r}"
    )

    # Positive control: the same call with a fresh identifier is accepted.
    fresh = ctx.unique_name("sim2real-csdup-two-")
    _snap(ctx, rds, cluster_id, fresh, "second")
    ctx.on_cleanup(lambda: _remove_snapshot(ctx, rds, fresh))
    _until(ctx, lambda: _describe_snapshot(rds, fresh),
           lambda s: s is not None and s["Status"] == "available",
           f"snapshot {fresh} to be available", 900)
    listed = _until(ctx, lambda: _manual_ids(rds, cluster_id), lambda ids: ids == {taken, fresh},
                    "both manual snapshots to be listed", 120)
    assert listed == {taken, fresh}, f"the cluster lists {sorted(listed)!r}"

    # Restore: once the first snapshot is deleted, the identical identifier is accepted again.
    rds.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=taken)
    _until(ctx, lambda: _describe_snapshot(rds, taken), lambda s: s is None,
           f"snapshot {taken} to be deleted", 300)
    again = _snap(ctx, rds, cluster_id, taken, "second")
    assert again["DBClusterSnapshotIdentifier"] == taken, (
        f"recreating under the freed identifier returned {again['DBClusterSnapshotIdentifier']!r}"
    )
    reborn = _until(ctx, lambda: _describe_snapshot(rds, taken),
                    lambda s: s is not None and s["Status"] == "available",
                    f"recreated snapshot {taken} to be available", 900)
    assert reborn["SnapshotCreateTime"] > original["SnapshotCreateTime"], (
        f"the recreated snapshot's SnapshotCreateTime {reborn['SnapshotCreateTime']!r} is not after "
        f"the first one's {original['SnapshotCreateTime']!r}"
    )
    assert ("generation", "second") in _tag_pairs(rds, reborn["DBClusterSnapshotArn"]), (
        "the recreated snapshot does not carry the tags of the call that recreated it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
