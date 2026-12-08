"""delete-cluster-final-snapshot-id-already-taken-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-cluster-final-snapshot-id-already-taken-rejected"
GROUP = "final-snapshot"
SERVICES = ["redshift"]

_NODE_CHOICES = ("ra3.large", "ra3.xlplus", "dc2.large")


def _deadline_after(ctx, cap_s: float) -> float:
    """A monotonic deadline ``cap_s`` away, pulled in when the run has less time than that."""
    left = ctx.time_left()
    span = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    return time.monotonic() + span


def _until(ctx, read, done, cap_s: float, label: str, failed=None):
    """Read until ``done`` holds; a ``failed`` read or the deadline raises with the last read."""
    deadline = _deadline_after(ctx, cap_s)
    pause = 2.0
    while True:
        seen = read()
        if failed is not None and failed(seen):
            raise AssertionError(f"{label}: failed state {seen!r}")
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in time, last read {seen!r}")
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


def _describe(rs, cluster_id: str):
    try:
        return rs.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFound":
            return None
        raise


def _snapshot(rs, snapshot_id: str):
    try:
        found = rs.describe_cluster_snapshots(SnapshotIdentifier=snapshot_id)["Snapshots"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterSnapshotNotFound":
            return None
        raise
    return found[0] if found else None


def _remove_cluster(rs, cluster_id: str) -> None:
    """Delete without a final snapshot, waiting out an operation that holds the cluster, then until gone."""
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
    while _describe(rs, cluster_id) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {cluster_id} not gone 1200 s after its delete")
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)


def _orderable(rs, zones: list[str]) -> tuple[str, str]:
    """A preferred node type and a zone of ours where it is orderable as a single node."""
    for node_type in _NODE_CHOICES:
        for page in rs.get_paginator("describe_orderable_cluster_options").paginate(NodeType=node_type):
            for option in page["OrderableClusterOptions"]:
                if option.get("ClusterType") != "single-node":
                    continue
                names = {z["Name"] for z in option.get("AvailabilityZones", [])}
                usable = [z for z in zones if z in names]
                if usable:
                    return node_type, usable[0]
    raise AssertionError(f"no node type of {_NODE_CHOICES} is orderable single-node in {zones!r}")


def _delete_with_final(rs, cluster_id: str, final_id: str):
    """``("ok", response)`` or ``("refused", (code, message))``, waiting out an operation that
    still holds the cluster (InvalidClusterState) with at most 10 attempts."""
    pause = 2.0
    for attempt in range(10):
        try:
            return "ok", rs.delete_cluster(
                ClusterIdentifier=cluster_id,
                SkipFinalClusterSnapshot=False,
                FinalClusterSnapshotIdentifier=final_id,
            )["Cluster"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidClusterState" or attempt == 9:
                return "refused", (err["Code"], err.get("Message", ""))
        time.sleep(pause)
        pause = min(60.0, pause * 2)
    raise AssertionError("unreachable: the attempt loop always returns")


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """DeleteCluster whose final snapshot id names an existing manual snapshot is refused and the
    cluster and that snapshot stay as they were; a fresh final snapshot id deletes the cluster and
    leaves an available manual snapshot of it under that id.

    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_DeleteCluster.html
    """
    rs = ctx.client("redshift")
    net = ctx.network()
    node_type, zone = _orderable(rs, net.availability_zones)
    tag = [{"Key": "sim2real", "Value": CHECK}]

    group = ctx.unique_name("sim2real-rsfinal-sg-")
    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=group,
        Description="sim2real final snapshot subnet group",
        SubnetIds=[net.subnets[zone]],
        Tags=tag,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=group),
            "ClusterSubnetGroupNotFoundFault",
        )
    )

    cluster_id = ctx.unique_name("sim2real-rsfinal-")
    rs.create_cluster(
        ClusterIdentifier=cluster_id,
        ClusterType="single-node",
        NodeType=node_type,
        MasterUsername="opsadmin",
        MasterUserPassword=f"Fs{uuid.uuid4().hex[:14]}4K",
        ClusterSubnetGroupName=group,
        AvailabilityZone=zone,
        PubliclyAccessible=False,
        AutomatedSnapshotRetentionPeriod=1,
        Tags=tag,
    )
    ctx.on_cleanup(lambda cid=cluster_id: _remove_cluster(rs, cid))
    _until(
        ctx,
        lambda: _describe(rs, cluster_id),
        lambda c: c is not None and c["ClusterStatus"] == "available",
        900,
        f"cluster {cluster_id} available",
    )

    taken_id = ctx.unique_name("sim2real-rsfinal-taken-")
    rs.create_cluster_snapshot(SnapshotIdentifier=taken_id, ClusterIdentifier=cluster_id, Tags=tag)
    ctx.on_cleanup(
        _teardown(
            lambda sid=taken_id: rs.delete_cluster_snapshot(SnapshotIdentifier=sid),
            "ClusterSnapshotNotFound",
        )
    )
    taken = _until(
        ctx,
        lambda: _snapshot(rs, taken_id),
        lambda s: s is not None and s["Status"] == "available",
        900,
        f"snapshot {taken_id} available",
        failed=lambda s: s is not None and s["Status"] == "failed",
    )

    outcome = _delete_with_final(rs, cluster_id, taken_id)
    if outcome[0] == "ok":
        raise AssertionError(f"DeleteCluster with an existing final snapshot id was accepted: {outcome[1]!r}")
    code, message = outcome[1]
    assert code == "ClusterSnapshotAlreadyExists", f"the refusal code was {code!r}"
    assert (
        message.startswith("Cannot create the snapshot because a snapshot with the identifier ")
        and message.endswith(" already exists.")
        and taken_id in message
    ), f"the refusal message reads {message.replace(taken_id, '<snapshot>')!r}"

    still = _describe(rs, cluster_id)
    assert still is not None and still["ClusterStatus"] == "available", (
        f"after the refused delete the cluster reads {still!r}, expected it still available"
    )
    same = _snapshot(rs, taken_id)
    assert same is not None and same["SnapshotCreateTime"] == taken["SnapshotCreateTime"], (
        f"the snapshot whose id was named changed: before {taken!r}, after {same!r}"
    )
    assert same["Status"] == "available" and same["ClusterIdentifier"] == cluster_id, (
        f"the existing snapshot reads {same!r} after the refused delete"
    )

    final_id = ctx.unique_name("sim2real-rsfinal-last-")
    ctx.on_cleanup(
        _teardown(
            lambda sid=final_id: rs.delete_cluster_snapshot(SnapshotIdentifier=sid),
            "ClusterSnapshotNotFound",
        )
    )
    accepted = _delete_with_final(rs, cluster_id, final_id)
    assert accepted[0] == "ok", f"DeleteCluster with a fresh final snapshot id was refused: {accepted[1]!r}"
    assert accepted[1]["ClusterIdentifier"] == cluster_id, (
        f"the delete answered for {accepted[1]['ClusterIdentifier']!r}, not {cluster_id!r}"
    )

    _until(
        ctx,
        lambda: _describe(rs, cluster_id),
        lambda c: c is None,
        1200,
        f"cluster {cluster_id} gone after its delete",
    )
    final = _until(
        ctx,
        lambda: _snapshot(rs, final_id),
        lambda s: s is not None and s["Status"] == "available",
        600,
        f"final snapshot {final_id} available",
        failed=lambda s: s is not None and s["Status"] == "failed",
    )
    assert final["SnapshotType"] == "manual", f"the final snapshot is {final['SnapshotType']!r}, expected 'manual'"
    assert final["ClusterIdentifier"] == cluster_id, (
        f"the final snapshot names cluster {final['ClusterIdentifier']!r}, not the deleted one"
    )
    assert final["SnapshotCreateTime"] > taken["SnapshotCreateTime"], (
        f"the final snapshot was created at {final['SnapshotCreateTime']!r}, not after "
        f"the earlier manual snapshot at {taken['SnapshotCreateTime']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
