"""restored-cluster-reports-a-completed-restore-status."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restored-cluster-reports-a-completed-restore-status"
GROUP = "snapshot-restore"
SERVICES = ["redshift"]

_NODE_CHOICES = ("ra3.large", "ra3.xlplus", "dc2.large")
_DB_NAME = "salesdb"
_GONE = ("ClusterNotFound",)
_SNAP_GONE = ("ClusterSnapshotNotFound",)
_SUBNET_GROUP_GONE = ("ClusterSubnetGroupNotFoundFault",)


def _wait_cap(ctx, cap_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, or less when the run has less time left."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - 30.0))


def _poll(ctx, read, done, cap_s: float, what: str, fail=None):
    """Re-read until ``done(value)``; raise at once when ``fail(value)``, or at the deadline."""
    deadline = time.monotonic() + _wait_cap(ctx, cap_s)
    pause = 2.0
    while True:
        value = read()
        if fail is not None and fail(value):
            raise AssertionError(f"{what} reached a failed state: {value!r}")
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(20.0, pause * 1.5)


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


def _cluster_or_none(rs, cluster_id: str):
    try:
        return rs.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFound":
            return None
        raise


def _drop_cluster(rs, cluster_id: str) -> None:
    """Delete a cluster without a final snapshot once no operation holds it, then wait it out."""
    for attempt in range(10):
        try:
            rs.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFound":
                return
            if code != "InvalidClusterState" or attempt == 9:
                raise
            time.sleep(min(60, 5 * 2**attempt))
    deadline = time.monotonic() + 1200
    pause = 2.0
    while _cluster_or_none(rs, cluster_id) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {cluster_id} still present 1200 s after its delete")
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)


def _pick_node_type(rs, zones: list[str]) -> tuple[str, str]:
    """The first preferred node type orderable as single-node in a zone the network has a subnet in."""
    for node_type in _NODE_CHOICES:
        pages = rs.get_paginator("describe_orderable_cluster_options").paginate(NodeType=node_type)
        for page in pages:
            for option in page["OrderableClusterOptions"]:
                if option.get("ClusterType") != "single-node":
                    continue
                offered = {z["Name"] for z in option.get("AvailabilityZones", [])}
                for zone in zones:
                    if zone in offered:
                        return node_type, zone
    raise AssertionError(f"none of {_NODE_CHOICES} is orderable single-node in zones {zones!r}")


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` draws; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


@tags(
    "axis:happy-path",
    "cap:c1",
    "cap:c4",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A cluster restored from a manual snapshot ends available with RestoreStatus completed, which
    a cluster that was created rather than restored never carries; deleting the restored cluster
    makes it unknown while the snapshot it came from stays available.

    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/working-with-snapshots.html
    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_RestoreStatus.html
    """
    rs = ctx.client("redshift")
    net = ctx.network()
    node_type, zone = _pick_node_type(rs, net.availability_zones)
    tag = [{"Key": "sim2real", "Value": CHECK}]

    subnet_group = ctx.unique_name("sim2real-rsrestore-sg-")
    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=subnet_group,
        Description="sim2real restore status subnet group",
        SubnetIds=[net.subnets[zone]],
        Tags=tag,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=subnet_group),
            *_SUBNET_GROUP_GONE,
        )
    )

    db_user = "salesadmin"
    db_password = f"Rs{uuid.uuid4().hex[:14]}7Q"
    source_id = ctx.unique_name("sim2real-rsrestore-src-")
    rs.create_cluster(
        ClusterIdentifier=source_id,
        ClusterType="single-node",
        NodeType=node_type,
        DBName=_DB_NAME,
        MasterUsername=db_user,
        MasterUserPassword=db_password,
        ClusterSubnetGroupName=subnet_group,
        AvailabilityZone=zone,
        PubliclyAccessible=False,
        AutomatedSnapshotRetentionPeriod=1,
        Tags=tag,
    )
    ctx.on_cleanup(lambda cid=source_id: _drop_cluster(rs, cid))

    source = _poll(
        ctx,
        lambda: _cluster_or_none(rs, source_id),
        lambda c: c is not None and c["ClusterStatus"] == "available",
        900,
        f"cluster {source_id} to become available",
    )
    assert "RestoreStatus" not in source, (
        f"a cluster created by CreateCluster carries RestoreStatus {source.get('RestoreStatus')!r}"
    )

    snapshot_id = ctx.unique_name("sim2real-rsrestore-snap-")
    made = rs.create_cluster_snapshot(
        SnapshotIdentifier=snapshot_id, ClusterIdentifier=source_id, Tags=tag
    )["Snapshot"]
    ctx.on_cleanup(
        _teardown(
            lambda sid=snapshot_id: rs.delete_cluster_snapshot(SnapshotIdentifier=sid),
            *_SNAP_GONE,
        )
    )
    assert made["SnapshotIdentifier"] == snapshot_id, f"snapshot id echoed as {made['SnapshotIdentifier']!r}"

    def _snapshot():
        found = rs.describe_cluster_snapshots(SnapshotIdentifier=snapshot_id)["Snapshots"]
        return found[0] if found else None

    snap = _poll(
        ctx,
        _snapshot,
        lambda s: s is not None and s["Status"] == "available",
        900,
        f"snapshot {snapshot_id} to become available",
        fail=lambda s: s is not None and s["Status"] == "failed",
    )
    assert snap["SnapshotType"] == "manual", f"SnapshotType was {snap['SnapshotType']!r}, expected 'manual'"
    assert snap["ClusterIdentifier"] == source_id, (
        f"the snapshot names cluster {snap['ClusterIdentifier']!r}, not the source it was taken of"
    )

    restored_id = ctx.unique_name("sim2real-rsrestore-dst-")
    begun = rs.restore_from_cluster_snapshot(
        ClusterIdentifier=restored_id,
        SnapshotIdentifier=snapshot_id,
        ClusterSubnetGroupName=subnet_group,
        AvailabilityZone=zone,
        PubliclyAccessible=False,
        AutomatedSnapshotRetentionPeriod=1,
    )["Cluster"]
    ctx.on_cleanup(lambda cid=restored_id: _drop_cluster(rs, cid))
    assert begun["ClusterIdentifier"] == restored_id, (
        f"the restore answered for cluster {begun['ClusterIdentifier']!r}, not {restored_id!r}"
    )

    restored = _poll(
        ctx,
        lambda: _cluster_or_none(rs, restored_id),
        lambda c: c is not None
        and c["ClusterStatus"] == "available"
        and c.get("RestoreStatus", {}).get("Status") == "completed",
        1200,
        f"restored cluster {restored_id} to be available with RestoreStatus completed",
        fail=lambda c: c is not None and c.get("RestoreStatus", {}).get("Status") == "failed",
    )
    assert restored["NodeType"] == node_type, (
        f"restored NodeType {restored['NodeType']!r}, expected the snapshot's {node_type!r}"
    )
    assert restored["NumberOfNodes"] == 1, f"restored NumberOfNodes {restored['NumberOfNodes']!r}, expected 1"
    assert restored["DBName"] == _DB_NAME, f"restored DBName {restored['DBName']!r}, expected {_DB_NAME!r}"
    assert restored["MasterUsername"] == db_user, (
        f"restored admin user {restored['MasterUsername']!r}, expected {db_user!r}"
    )
    assert restored["ClusterSubnetGroupName"] == subnet_group, (
        f"restored into subnet group {restored['ClusterSubnetGroupName']!r}, not the one requested"
    )

    source_after = _cluster_or_none(rs, source_id)
    assert source_after is not None and "RestoreStatus" not in source_after, (
        f"restoring from its snapshot changed the source's RestoreStatus to "
        f"{(source_after or {}).get('RestoreStatus')!r}"
    )

    _drop_cluster(rs, restored_id)
    code, message = _error(lambda: rs.describe_clusters(ClusterIdentifier=restored_id))
    assert code == "ClusterNotFound", f"DescribeClusters of the deleted restored cluster answered {code!r}"
    assert message.startswith("Cluster ") and message.endswith(" not found.") and restored_id in message, (
        f"DescribeClusters not-found message reads {message.replace(restored_id, '<cluster>')!r}"
    )
    code, message = _error(lambda: rs.reboot_cluster(ClusterIdentifier=restored_id))
    assert code == "ClusterNotFound", f"RebootCluster of the deleted restored cluster answered {code!r}"
    assert message.startswith("Cluster not found: ") and message.endswith(restored_id), (
        f"RebootCluster not-found message reads {message.replace(restored_id, '<cluster>')!r}"
    )

    kept = _snapshot()
    assert kept is not None and kept["Status"] == "available", (
        f"the source snapshot after the restored cluster was deleted reads {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
