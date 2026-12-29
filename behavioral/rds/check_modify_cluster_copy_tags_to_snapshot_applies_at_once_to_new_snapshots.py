"""modify-cluster-copy-tags-to-snapshot-applies-at-once-to-new-snapshots."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-cluster-copy-tags-to-snapshot-applies-at-once-to-new-snapshots"
GROUP = "cluster-snapshot-tags"
SERVICES = ["rds"]

_ENGINE = "aurora-postgresql"
_OWN_TAGS = {"sim2real": CHECK, "cost-centre": "ledger-7"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, what: str, cap_s: float = 1200.0):
    """Read until ``done(value)``, backing off from 2 s; raises when the time runs out."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60))
    end = time.monotonic() + cap
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"{what}: not reached in {cap:.0f}s, last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)  # provisioning takes minutes


def _absent(read, code: str):
    """A probe that is True once ``read()`` raises ``code``."""

    def probe() -> bool:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == code:
                return True
            raise
        return False

    return probe


def _cluster(rds, cluster_id: str) -> dict:
    return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]


def _delete_cluster(ctx, rds, cluster_id: str) -> None:
    try:
        rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
    _wait(ctx, _absent(lambda: _cluster(rds, cluster_id), "DBClusterNotFoundFault"), bool,
          f"deletion of cluster {cluster_id}")


def _delete_snapshot(ctx, rds, snapshot_id: str) -> None:
    try:
        rds.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterSnapshotNotFoundFault":
            raise
    _wait(ctx, _absent(
        lambda: rds.describe_db_cluster_snapshots(DBClusterSnapshotIdentifier=snapshot_id),
        "DBClusterSnapshotNotFoundFault",
    ), bool, f"deletion of snapshot {snapshot_id}")


def _when_available(ctx, rds, cluster_id: str, call):
    """Run ``call`` once the cluster reads available, again if a background backup still holds it."""
    for attempt in range(8):
        _wait(ctx, lambda: _cluster(rds, cluster_id), lambda c: c["Status"] == "available",
              f"cluster {cluster_id} available")
        try:
            return call()
        except ClientError as exc:
            # an automated backup can start right after the cluster first reads available
            if exc.response["Error"]["Code"] != "InvalidDBClusterStateFault" or attempt == 7:
                raise
        time.sleep(2.0 * (attempt + 1))
    raise AssertionError(f"cluster {cluster_id} never accepted the call")


def _snapshot_tags(ctx, rds, cluster_id: str, snapshot_id: str) -> dict:
    """Take a manual snapshot with no tags of its own and return the tags it ends up with."""
    _when_available(ctx, rds, cluster_id, lambda: rds.create_db_cluster_snapshot(
        DBClusterSnapshotIdentifier=snapshot_id, DBClusterIdentifier=cluster_id
    ))
    ctx.on_cleanup(lambda s=snapshot_id: _delete_snapshot(ctx, rds, s))
    snap = _wait(
        ctx,
        lambda: rds.describe_db_cluster_snapshots(
            DBClusterSnapshotIdentifier=snapshot_id
        )["DBClusterSnapshots"][0],
        lambda s: s["Status"] == "available",
        f"snapshot {snapshot_id} available",
    )
    arn = snap["DBClusterSnapshotArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:rds:{re.escape(ctx.region)}:{ctx.account}:cluster-snapshot:"
        rf"{re.escape(snapshot_id)}",
        arn,
    ), f"snapshot {snapshot_id} reports an ARN of an unexpected shape: {arn!r}"
    listed = rds.list_tags_for_resource(ResourceName=arn)["TagList"]
    return {t["Key"]: t["Value"] for t in listed}


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Turning CopyTagsToSnapshot on, then off, takes effect at once and leaves the cluster available:
    a snapshot taken after each change carries the cluster's tags only while it is on.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Aurora.Modifying.html
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBCluster.html
    """
    rds = ctx.client("rds")
    net = ctx.network()
    cluster_id = ctx.unique_name("sim2real-ctts-").lower()
    subnet_group = ctx.unique_name("sim2real-ctts-sng-").lower()
    tag_list = [{"Key": k, "Value": v} for k, v in _OWN_TAGS.items()]

    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group, DBSubnetGroupDescription="sim2real snapshot tags",
        SubnetIds=list(net.subnet_ids), Tags=tag_list,
    )
    ctx.on_cleanup(_teardown(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnet_group),
        "DBSubnetGroupNotFoundFault",
    ))
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id, Engine=_ENGINE, EngineVersion="16",
        MasterUsername="app_admin", MasterUserPassword="Sim2Real#pass91",
        DBSubnetGroupName=subnet_group, CopyTagsToSnapshot=False, Tags=tag_list,
    )
    ctx.on_cleanup(lambda: _delete_cluster(ctx, rds, cluster_id))
    _wait(ctx, lambda: _cluster(rds, cluster_id), lambda c: c["Status"] == "available",
          f"cluster {cluster_id} available")

    modified = _when_available(ctx, rds, cluster_id, lambda: rds.modify_db_cluster(
        DBClusterIdentifier=cluster_id, CopyTagsToSnapshot=True, ApplyImmediately=False
    ))["DBCluster"]
    assert modified["CopyTagsToSnapshot"] is True, (
        f"ModifyDBCluster answered CopyTagsToSnapshot={modified.get('CopyTagsToSnapshot')!r}"
    )
    assert modified["Status"] == "available", (
        f"ModifyDBCluster left the cluster in status {modified['Status']!r}, expected available"
    )
    after_on = _cluster(rds, cluster_id)
    assert (after_on["Status"], after_on["CopyTagsToSnapshot"]) == ("available", True), (
        f"right after turning copying on the cluster reads status {after_on['Status']!r} and "
        f"CopyTagsToSnapshot={after_on.get('CopyTagsToSnapshot')!r}, expected available and True"
    )

    copied = _snapshot_tags(ctx, rds, cluster_id, ctx.unique_name("sim2real-ctts-on-").lower())
    assert copied == _OWN_TAGS, (
        f"a snapshot taken while copying is on carries {copied!r}, expected the cluster's {_OWN_TAGS!r}"
    )

    turned_off = _when_available(ctx, rds, cluster_id, lambda: rds.modify_db_cluster(
        DBClusterIdentifier=cluster_id, CopyTagsToSnapshot=False, ApplyImmediately=False
    ))["DBCluster"]
    assert (turned_off["Status"], turned_off["CopyTagsToSnapshot"]) == ("available", False), (
        f"ModifyDBCluster answered status {turned_off['Status']!r} and "
        f"CopyTagsToSnapshot={turned_off.get('CopyTagsToSnapshot')!r}, expected available and False"
    )
    after_off = _cluster(rds, cluster_id)
    assert (after_off["Status"], after_off["CopyTagsToSnapshot"]) == ("available", False), (
        f"right after turning copying off the cluster reads status {after_off['Status']!r} and "
        f"CopyTagsToSnapshot={after_off.get('CopyTagsToSnapshot')!r}, expected available and False"
    )

    bare = _snapshot_tags(ctx, rds, cluster_id, ctx.unique_name("sim2real-ctts-off-").lower())
    assert bare == {}, f"a snapshot taken after copying was turned off carries {bare!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
