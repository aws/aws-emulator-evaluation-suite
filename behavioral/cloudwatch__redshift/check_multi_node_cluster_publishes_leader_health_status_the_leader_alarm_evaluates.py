"""multi-node-cluster-publishes-leader-health-status-the-leader-alarm-evaluates."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "multi-node-cluster-publishes-leader-health-status-the-leader-alarm-evaluates"
GROUP = "environment-fidelity"
SERVICES = ["cloudwatch", "redshift"]

#: A 2-node RA3 cluster measured available in about 1.5 min with HealthStatus already readable, and
#: gone a few minutes after the delete; this is the ceiling to FAIL at.
_CLUSTER_DEADLINE_S = 900
_NODE_TYPES = ("ra3.large", "ra3.xlplus", "dc2.large")


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/redshift/latest/mgmt/metrics-listing.html
@tags("axis:happy-path", "concern:metrics", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """A 2-node cluster's ClusterNodes reports a LEADER plus two COMPUTE nodes, so AWS/Redshift
    HealthStatus publishes under NodeID=Leader (not the single-node NodeID=Shared spelling) and a
    leader-dimensioned alarm that never evaluates on one node settles at OK on a healthy leader.
    """
    rs = ctx.client("redshift")
    cw = ctx.client("cloudwatch")
    cluster = ctx.unique_name("sim2real-rshealth-")
    cid = {"Name": "ClusterIdentifier", "Value": cluster}
    leader_dims = [cid, {"Name": "NodeID", "Value": "Leader"}]
    alarm = f"{cluster}-HealthStatus-Leader"
    ctx.on_cleanup(lambda: _delete_cluster_net(rs, cluster))  # BEFORE the create
    rs.create_cluster(
        ClusterIdentifier=cluster, ClusterType="multi-node", NumberOfNodes=2,
        NodeType=_node_type(rs), DBName="quartzdb", MasterUsername="quartz_etl",
        MasterUserPassword="TestPassw0rd123", Encrypted=True, PubliclyAccessible=False,
        AutomatedSnapshotRetentionPeriod=1, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    cw.put_metric_alarm(
        AlarmName=alarm, Namespace="AWS/Redshift", MetricName="HealthStatus", Dimensions=leader_dims,
        Statistic="Average", Period=60, EvaluationPeriods=1, DatapointsToAlarm=1, Threshold=1.0,
        ComparisonOperator="LessThanThreshold", ActionsEnabled=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[alarm]))
    c = _poll(lambda: _cluster(rs, cluster), lambda x: x["ClusterStatus"] == "available",
              timeout_s=_CLUSTER_DEADLINE_S, interval_s=15, description=f"{cluster} available")
    roles = [n.get("NodeRole") for n in c.get("ClusterNodes") or []]
    assert (c["NumberOfNodes"], roles) == (2, ["LEADER", "COMPUTE-0", "COMPUTE-1"]), (
        f"a 2-node cluster has a leader and two compute nodes, got {(c['NumberOfNodes'], roles)!r}"
    )

    def series(node: str) -> list[dict]:
        now = datetime.now(timezone.utc)
        return cw.get_metric_statistics(
            Namespace="AWS/Redshift", MetricName="HealthStatus",
            Dimensions=[cid, {"Name": "NodeID", "Value": node}], StartTime=now - timedelta(minutes=60),
            EndTime=now, Period=60, Statistics=["Maximum"])["Datapoints"]

    lead = _poll(lambda: series("Leader"), lambda p: any(x["Maximum"] == 1.0 for x in p),
                 timeout_s=_CLUSTER_DEADLINE_S, interval_s=20,
                 description="the NodeID=Leader HealthStatus series reaching 1.0")
    assert lead, "the leader series should hold datapoints"
    state = _poll(lambda: cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"][0]["StateValue"],
                  lambda s: s == "OK", timeout_s=_CLUSTER_DEADLINE_S, interval_s=20,
                  description="the leader alarm evaluating to OK on a healthy leader")
    assert state == "OK", f"the leader alarm state is {state!r}"
    shared = series("Shared")
    assert shared == [], (
        f"a multi-node cluster has no SHARED node, so nothing is published under NodeID=Shared: {shared!r}"
    )


# ===== helpers =====
def _node_type(rs) -> str:
    offered, marker = set(), None
    while True:
        resp = rs.describe_orderable_cluster_options(**({"Marker": marker} if marker else {}))
        offered |= {o["NodeType"] for o in resp["OrderableClusterOptions"]
                    if o.get("ClusterType") == "multi-node"}
        marker = resp.get("Marker")
        if not marker:
            break
    chosen = next((t for t in _NODE_TYPES if t in offered), None)
    assert chosen, f"none of {_NODE_TYPES!r} is orderable multi-node here; offered {sorted(offered)!r}"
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
    left = _delete_cluster(rs, cluster)
    assert left == "gone", f"cluster {cluster} teardown left it {left!r}"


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
