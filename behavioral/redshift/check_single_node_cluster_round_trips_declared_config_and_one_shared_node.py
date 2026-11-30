"""single-node-cluster-round-trips-declared-config-and-one-shared-node."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "single-node-cluster-round-trips-declared-config-and-one-shared-node"
GROUP = "cluster-config"
SERVICES = ["redshift"]

#: A single-node RA3 cluster is available in about 2 min and gone in about 3; this is the
#: ceiling to FAIL at, and declaring it > 300 s lifts the teardown budget to match.
_CLUSTER_DEADLINE_S = 900
_NODE_TYPES = ("ra3.large", "ra3.xlplus", "dc2.large")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An available single-node cluster describes every declared setting, NumberOfNodes 1, and one
    ClusterNodes entry with NodeRole SHARED (a single node is both leader and compute, so no
    metrics are published under NodeID=Leader).
    """
    rs = ctx.client("redshift")
    tok = ctx.unique_name("sim2real-rshealth-")
    group, cluster = f"{tok}-pg", f"{tok}-global"
    rs.create_cluster_parameter_group(ParameterGroupName=group, ParameterGroupFamily="redshift-1.0",
                                      Description="Parameter group for Redshift clusters")
    ctx.on_cleanup(lambda: rs.delete_cluster_parameter_group(ParameterGroupName=group))
    rs.modify_cluster_parameter_group(ParameterGroupName=group, Parameters=[
        {"ParameterName": "require_ssl", "ParameterValue": "true"},
        {"ParameterName": "enable_user_activity_logging", "ParameterValue": "true"}])

    node_type = _node_type(rs)
    ctx.on_cleanup(lambda: _delete_cluster_net(rs, cluster))  # BEFORE the create
    rs.create_cluster(
        ClusterIdentifier=cluster, ClusterType="single-node", NodeType=node_type, DBName="quartzdb",
        MasterUsername="quartz_etl", MasterUserPassword="TestPassw0rd123",
        ClusterParameterGroupName=group, Encrypted=True, PubliclyAccessible=False,
        EnhancedVpcRouting=False, AutomatedSnapshotRetentionPeriod=1,
        ManualSnapshotRetentionPeriod=-1, AllowVersionUpgrade=True, MaintenanceTrackName="trailing",
        PreferredMaintenanceWindow="wed:04:00-wed:04:30",
        Tags=[{"Key": "quartz-service", "Value": "QuartzGarnet"}],
    )
    c = _poll(lambda: _cluster(rs, cluster), lambda x: x["ClusterStatus"] == "available",
              timeout_s=_budget_s(ctx, _CLUSTER_DEADLINE_S), interval_s=1, description=f"{cluster} available", ctx=ctx)

    assert c["ClusterAvailabilityStatus"] == "Available", (
        f"an available cluster should report ClusterAvailabilityStatus Available, got "
        f"{c.get('ClusterAvailabilityStatus')!r}"
    )
    assert c["NumberOfNodes"] == 1, f"a single-node cluster has 1 node, got {c['NumberOfNodes']!r}"
    roles = [n.get("NodeRole") for n in c.get("ClusterNodes") or []]
    assert roles == ["SHARED"], f"the one node of a single-node cluster is SHARED, got {roles!r}"
    declared = {k: c.get(k) for k in (
        "NodeType", "DBName", "MasterUsername", "Encrypted", "PubliclyAccessible",
        "EnhancedVpcRouting", "AutomatedSnapshotRetentionPeriod", "ManualSnapshotRetentionPeriod",
        "AllowVersionUpgrade", "MaintenanceTrackName", "PreferredMaintenanceWindow")}
    want = {"NodeType": node_type, "DBName": "quartzdb", "MasterUsername": "quartz_etl",
            "Encrypted": True, "PubliclyAccessible": False, "EnhancedVpcRouting": False,
            "AutomatedSnapshotRetentionPeriod": 1, "ManualSnapshotRetentionPeriod": -1,
            "AllowVersionUpgrade": True, "MaintenanceTrackName": "trailing",
            "PreferredMaintenanceWindow": "wed:04:00-wed:04:30"}
    assert declared == want, f"the cluster describes as {declared!r}, declared {want!r}"
    groups = [(g["ParameterGroupName"], g["ParameterApplyStatus"]) for g in c["ClusterParameterGroups"]]
    assert groups == [(group, "in-sync")], f"the custom parameter group should be in sync: {groups!r}"
    tags_ = sorted((t["Key"], t["Value"]) for t in c.get("Tags") or [])
    assert tags_ == [("quartz-service", "QuartzGarnet")], f"cluster tags round-trip as {tags_!r}"

    deleted = _delete_cluster(rs, cluster, _budget_s(ctx, _CLUSTER_DEADLINE_S), ctx=ctx)
    if deleted != "gone" and _budget_spent(ctx):
        raise TimeoutError(f"{cluster} gone: the run budget ended first; not graded")
    assert deleted == "gone", f"{cluster} did not finish deleting"


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _node_type(rs) -> str:
    offered, marker = set(), None
    while True:
        resp = rs.describe_orderable_cluster_options(**({"Marker": marker} if marker else {}))
        offered |= {o["NodeType"] for o in resp["OrderableClusterOptions"]
                    if o.get("ClusterType") == "single-node"}
        marker = resp.get("Marker")
        if not marker:
            break
    chosen = next((t for t in _NODE_TYPES if t in offered), None)
    assert chosen, f"none of {_NODE_TYPES!r} is orderable single-node here; offered {sorted(offered)!r}"
    return chosen


def _cluster(rs, cluster: str) -> dict:
    found = rs.describe_clusters(ClusterIdentifier=cluster)["Clusters"]
    assert len(found) == 1, f"{cluster!r} should describe exactly once, got {found!r}"
    return found[0]


def _delete_cluster(rs, cluster: str, timeout_s: float = _CLUSTER_DEADLINE_S, ctx=None) -> str:
    """Request the delete (retrying the documented refusal while the cluster is still busy), then
    poll to ClusterNotFound. Returns "gone" or the last status seen."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            rs.delete_cluster(ClusterIdentifier=cluster, SkipFinalClusterSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFound":
                return "gone"
            if code != "InvalidClusterState":
                raise
            if time.monotonic() >= deadline:
                if ctx is not None and _budget_spent(ctx):
                    raise TimeoutError(f"DeleteCluster {cluster} accepted: the run budget ended first; not graded") from exc
                raise
        time.sleep(2)
    last = None
    while time.monotonic() < deadline:
        try:
            last = rs.describe_clusters(ClusterIdentifier=cluster)["Clusters"][0]["ClusterStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ClusterNotFound":
                return "gone"
            raise
        time.sleep(1)
    return str(last)


def _delete_cluster_net(rs, cluster: str) -> None:
    try:
        left = _delete_cluster(rs, cluster)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("ClusterNotFound",):
            raise RuntimeError(f"cluster {cluster}: {type(exc).__name__}: {exc}") from exc
        return
    if left != "gone":
        raise RuntimeError(f"cluster {cluster} still {left!r}")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition", ctx=None):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            if ctx is not None and _budget_spent(ctx):
                raise TimeoutError(f"{description}: the run budget ended first; not graded")
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
