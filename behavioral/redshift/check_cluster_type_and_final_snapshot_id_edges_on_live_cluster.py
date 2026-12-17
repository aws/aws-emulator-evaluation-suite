"""cluster-type-and-final-snapshot-id-edges-on-live-cluster."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-type-and-final-snapshot-id-edges-on-live-cluster"
GROUP = "identifier-edges"
SERVICES = ["redshift"]

_SMALLEST_FIRST = ("dc2.large", "ra3.large", "ra3.xlplus")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, probe, ready, what: str, cap_s: float):
    """Poll ``probe`` until ``ready`` holds, within ``cap_s`` and what the run has left."""
    left = ctx.time_left()
    span = cap_s if left is None else max(10.0, min(cap_s, left - 20.0))
    deadline = time.monotonic() + span
    delay = 2.0
    while True:
        seen = probe()
        if ready(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {span:.0f}s; last read {seen!r}")
        time.sleep(delay)
        delay = min(30.0, delay * 1.5)


def _cluster(rs, cluster_id: str):
    try:
        return rs.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFound":
            return None
        raise


def _snap(rs, snapshot_id: str):
    try:
        rows = rs.describe_cluster_snapshots(SnapshotIdentifier=snapshot_id)["Snapshots"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterSnapshotNotFound":
            return None
        raise
    return rows[0] if rows else None


def _refusal(fn) -> tuple[int, str, str]:
    """``(status, code, message)`` of the refusal ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {answer!r}")


def _drop_cluster(ctx, rs, cluster_id: str) -> None:
    """Delete the cluster with no final snapshot unless it is already going, then wait until gone."""
    current = _cluster(rs, cluster_id)
    if current is None:
        return
    if current["ClusterStatus"] not in ("deleting", "final-snapshot"):
        _wait(ctx, lambda: _cluster(rs, cluster_id),
              lambda c: c is None or c["ClusterStatus"] in ("available", "deleting", "final-snapshot"),
              f"cluster {cluster_id} out of a transitional state", 900)
        try:
            rs.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClusterNotFound":
                raise
    _wait(ctx, lambda: _cluster(rs, cluster_id), lambda c: c is None,
          f"cluster {cluster_id} deleted", 1200)


def _drop_snapshot(ctx, rs, snapshot_id: str) -> None:
    """Once the snapshot leaves creating, delete it and wait until it no longer reads back."""
    seen = _wait(ctx, lambda: _snap(rs, snapshot_id),
                 lambda s: s is None or s["Status"] != "creating",
                 f"snapshot {snapshot_id[:24]}... settled", 900)
    if seen is None:
        return
    try:
        rs.delete_cluster_snapshot(SnapshotIdentifier=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ClusterSnapshotNotFound":
            raise
    _wait(ctx, lambda: _snap(rs, snapshot_id), lambda s: s is None or s["Status"] == "deleted",
          f"snapshot {snapshot_id[:24]}... deleted", 300)


def _node_and_zone(rs, zones: list[str]) -> tuple[str, str]:
    for node in _SMALLEST_FIRST:
        for page in rs.get_paginator("describe_orderable_cluster_options").paginate(NodeType=node):
            for opt in page["OrderableClusterOptions"]:
                if opt.get("ClusterType") != "single-node":
                    continue
                offered = {z["Name"] for z in opt.get("AvailabilityZones", [])}
                for zone in zones:
                    if zone in offered:
                        return node, zone
    raise AssertionError(f"none of {_SMALLEST_FIRST} is orderable as a single node in {zones!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyCluster weighs ClusterType against its enum only beside a node type and count, and
    DeleteCluster refuses a 256-character final snapshot id, both leaving the cluster as it was;
    a 255-character final snapshot id is accepted and names the snapshot the delete leaves.

    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_DeleteCluster.html
    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_ModifyCluster.html
    """
    rs = ctx.client("redshift")
    net = ctx.network()
    node, zone = _node_and_zone(rs, net.availability_zones)
    label = [{"Key": "sim2real", "Value": CHECK}]

    group = ctx.unique_name("sim2real-rsedge-net-")
    rs.create_cluster_subnet_group(ClusterSubnetGroupName=group, Description="sim2real edge probe",
                                   SubnetIds=[net.subnets[zone]], Tags=label)
    ctx.on_cleanup(_teardown(lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=group),
                             "ClusterSubnetGroupNotFoundFault"))

    cluster_id = ctx.unique_name("sim2real-rsedge-")
    rs.create_cluster(ClusterIdentifier=cluster_id, ClusterType="single-node", NodeType=node,
                      MasterUsername="edgeadmin", MasterUserPassword=f"Ed{uuid.uuid4().hex[:16]}9Q",
                      ClusterSubnetGroupName=group, AvailabilityZone=zone, PubliclyAccessible=False,
                      Tags=label)
    ctx.on_cleanup(lambda cid=cluster_id: _drop_cluster(ctx, rs, cid), holds_earlier=True)
    _wait(ctx, lambda: _cluster(rs, cluster_id),
                   lambda c: c is not None and c["ClusterStatus"] == "available",
                   f"cluster {cluster_id} available", 1200)

    created = rs.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"][0]
    assert created["NumberOfNodes"] == 1, f"the new cluster has {created['NumberOfNodes']!r} nodes"

    # ClusterType sent alone is not weighed against its enum: there is nothing to change.
    alone = _refusal(lambda: rs.modify_cluster(ClusterIdentifier=cluster_id, ClusterType="triple-node"))
    assert alone == (400, "InvalidParameterCombination", "No modifications were requested"), (
        f"an unlisted ClusterType sent alone answered {alone!r}"
    )
    unlisted = _refusal(lambda: rs.modify_cluster(
        ClusterIdentifier=cluster_id, ClusterType="triple-node", NodeType=node, NumberOfNodes=1))
    assert unlisted == (400, "InvalidParameterValue",
                        "Invalid cluster type. Cluster type can be one of multi-node or single-node"), (
        f"an unlisted ClusterType with a node type and count answered {unlisted!r}"
    )
    listed = _refusal(lambda: rs.modify_cluster(
        ClusterIdentifier=cluster_id, ClusterType="multi-node", NodeType=node, NumberOfNodes=1))
    assert listed == (400, "InvalidParameterCombination",
                      "Number of nodes for cluster type multi-node must be greater than or equal to 2"), (
        f"the listed type multi-node with one node answered {listed!r}, not the node-count refusal"
    )
    after_modify = _cluster(rs, cluster_id)
    assert after_modify is not None and after_modify["ClusterStatus"] == "available", (
        f"after the refused modifications the cluster reads {after_modify!r}"
    )
    assert after_modify["NumberOfNodes"] == 1 and not after_modify.get("PendingModifiedValues"), (
        f"the refused modifications left nodes {after_modify['NumberOfNodes']!r}, "
        f"pending {after_modify.get('PendingModifiedValues')!r}"
    )

    stem = ctx.unique_name("sim2real-rsedge-final-")
    at_max = (stem + uuid.uuid4().hex * 8)[:255]
    past_max = at_max + "x"
    try:
        answer = rs.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=False,
                                   FinalClusterSnapshotIdentifier=past_max)
    except ClientError as exc:
        too_long = (exc.response["ResponseMetadata"]["HTTPStatusCode"],
                    exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda sid=past_max: _drop_snapshot(ctx, rs, sid))
        raise AssertionError(f"a 256-character final snapshot id was accepted: {answer['Cluster']['ClusterStatus']!r}")
    assert too_long == (400, "InvalidParameterValue",
                        "The parameter FinalClusterSnapshotIdentifier is not a valid identifier "
                        "because it is longer than 255 characters."), (
        f"a 256-character final snapshot id answered {too_long!r}"
    )
    kept = _cluster(rs, cluster_id)
    assert kept is not None and kept["ClusterStatus"] == "available", (
        f"after the refused delete the cluster reads {kept!r}, expected it still available"
    )

    ctx.on_cleanup(lambda sid=at_max: _drop_snapshot(ctx, rs, sid))
    accepted = rs.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=False,
                                 FinalClusterSnapshotIdentifier=at_max)["Cluster"]
    assert accepted["ClusterIdentifier"] == cluster_id, (
        f"the delete answered for a cluster id of length {len(accepted['ClusterIdentifier'])}"
    )
    _wait(ctx, lambda: _cluster(rs, cluster_id), lambda c: c is None,
          f"cluster {cluster_id} deleted", 1200)
    final = _wait(ctx, lambda: _snap(rs, at_max),
                  lambda snap: snap is not None and snap["Status"] in ("available", "failed"),
                  "the final snapshot settled", 900)
    assert final["Status"] == "available", f"the final snapshot ended {final['Status']!r}"
    assert final["SnapshotIdentifier"] == at_max, (
        f"the final snapshot reads back an id of length {len(final['SnapshotIdentifier'])}, "
        "not the 255-character id the delete named"
    )
    assert final["SnapshotType"] == "manual" and final["ClusterIdentifier"] == cluster_id, (
        f"the final snapshot is type {final['SnapshotType']!r} of a cluster id of length "
        f"{len(final['ClusterIdentifier'])}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
