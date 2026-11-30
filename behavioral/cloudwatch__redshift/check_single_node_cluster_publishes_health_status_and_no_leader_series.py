"""single-node-cluster-publishes-health-status-and-no-leader-series."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "single-node-cluster-publishes-health-status-and-no-leader-series"
GROUP = "environment-fidelity"
SERVICES = ["cloudwatch", "redshift"]

#: A single-node RA3 cluster measured available in about 2 min, its first HealthStatus datapoint
#: about a minute later, and gone about 3 min after the delete; this is the ceiling to FAIL at.
_CLUSTER_DEADLINE_S = 900
_NODE_TYPES = ("ra3.large", "ra3.xlplus", "dc2.large")


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/redshift/latest/mgmt/metrics-listing.html
@tags("axis:negative-delivery", "concern:metrics", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """A live single-node cluster publishes AWS/Redshift HealthStatus at ClusterIdentifier and Shared.

    No NodeID=Leader series exists: the absence is graded behind a control proving the other two
    dimensions are live and healthy first.
    """
    rs = ctx.client("redshift")
    cw = ctx.client("cloudwatch")
    cluster = ctx.unique_name("sim2real-rshealth-")
    ctx.on_cleanup(lambda: _delete_cluster_net(rs, cluster))  # BEFORE the create
    rs.create_cluster(
        ClusterIdentifier=cluster, ClusterType="single-node", NodeType=_node_type(rs),
        DBName="quartzdb", MasterUsername="quartz_etl", MasterUserPassword="TestPassw0rd123",
        Encrypted=True, PubliclyAccessible=False, AutomatedSnapshotRetentionPeriod=1,
        Tags=[{"Key": "sim2real-behavioral", "Value": "true"}],
    )
    c = _poll(lambda: _cluster(rs, cluster), lambda x: x["ClusterStatus"] == "available",
              timeout_s=_CLUSTER_DEADLINE_S, interval_s=15, description=f"{cluster} available")
    roles = [n.get("NodeRole") for n in c.get("ClusterNodes") or []]
    assert roles == ["SHARED"], f"a single-node cluster's one node is SHARED, got {roles!r}"

    def series(node: str | None) -> list[dict]:
        dims = [{"Name": "ClusterIdentifier", "Value": cluster}]
        if node:
            dims.append({"Name": "NodeID", "Value": node})
        now = datetime.now(timezone.utc)
        pts = cw.get_metric_statistics(
            Namespace="AWS/Redshift", MetricName="HealthStatus", Dimensions=dims,
            StartTime=now - timedelta(minutes=60), EndTime=now, Period=60,
            Statistics=["Average", "Maximum", "Minimum"])["Datapoints"]
        return sorted(pts, key=lambda p: p["Timestamp"])

    live = _poll(lambda: series(None), lambda p: any(x["Maximum"] == 1.0 for x in p),
                 timeout_s=_CLUSTER_DEADLINE_S, interval_s=20,
                 description="the cluster-wide HealthStatus series reaching 1.0")
    seen = len(live)
    grown = _poll(lambda: series(None), lambda p: len(p) >= seen + 2, timeout_s=_CLUSTER_DEADLINE_S,
                  interval_s=20, description="two further minutes of cluster-wide HealthStatus")
    # HealthStatus is a 0/1 flag; a healthy cluster's first datapoint can briefly read 0.0.
    values = sorted({x["Minimum"] for x in grown} | {x["Maximum"] for x in grown})
    assert set(values) <= {0.0, 1.0} and grown[-1]["Maximum"] == 1.0, (
        f"HealthStatus is a 0/1 health flag that a healthy cluster holds at 1.0; series {grown!r}"
    )
    shared = series("Shared")
    assert {x["Timestamp"] for x in shared} >= {x["Timestamp"] for x in live}, (
        f"the Shared-node series should cover every cluster-wide minute already published: "
        f"cluster-wide {[str(x['Timestamp']) for x in live]!r}, shared {[str(x['Timestamp']) for x in shared]!r}"
    )
    leader = series("Leader")
    assert leader == [], (
        f"a single-node cluster publishes no NodeID=Leader HealthStatus, but the series holds {leader!r}"
    )


# ===== helpers =====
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


def _delete_cluster(rs, cluster: str) -> str:
    """Request the delete (retrying the documented refusal while the cluster is still busy), then
    poll to ClusterNotFound. Returns "gone" or the last status seen."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _CLUSTER_DEADLINE_S
    while True:
        try:
            rs.delete_cluster(ClusterIdentifier=cluster, SkipFinalClusterSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFound":
                return "gone"
            if code != "InvalidClusterState" or time.monotonic() >= deadline:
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
        time.sleep(2)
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


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
