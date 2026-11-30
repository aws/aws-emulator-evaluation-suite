"""single-node-cluster-leader-health-alarm-stays-insufficient-data."""

from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "single-node-cluster-leader-health-alarm-stays-insufficient-data"
GROUP = "environment-fidelity"
SERVICES = ["cloudwatch", "redshift"]

#: A single-node RA3 cluster measured available in about 2 min, its first HealthStatus datapoint
#: about a minute later, and gone about 3 min after the delete; this is the ceiling to FAIL at.
_CLUSTER_DEADLINE_S = 900
_NODE_TYPES = ("ra3.large", "ra3.xlplus", "dc2.large")


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/redshift/latest/mgmt/metrics-listing.html
@tags("axis:negative-delivery", "concern:metrics", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """On a live single-node cluster the cluster-wide and Shared-node alarms evaluate (ALARM, OK).

    The leader-node alarm never leaves INSUFFICIENT_DATA: a single SHARED node has no Leader series.
    """
    rs = ctx.client("redshift")
    cw = ctx.client("cloudwatch")
    cluster = ctx.unique_name("sim2real-rshealth-")
    ctx.on_cleanup(lambda: _delete_cluster_net(rs, cluster))  # BEFORE the create
    rs.create_cluster(
        ClusterIdentifier=cluster, ClusterType="single-node", NodeType=_node_type(rs),
        DBName="quartzdb", MasterUsername="quartz_etl", MasterUserPassword="TestPassw0rd123",
        Encrypted=True, PubliclyAccessible=False, AutomatedSnapshotRetentionPeriod=1,
    )
    c = _poll(lambda: _cluster(rs, cluster), lambda x: x["ClusterStatus"] == "available",
              timeout_s=_CLUSTER_DEADLINE_S, interval_s=15, description=f"{cluster} available")
    roles = [n.get("NodeRole") for n in c.get("ClusterNodes") or []]
    assert roles == ["SHARED"], f"a single-node cluster's one node is SHARED, got {roles!r}"

    cid = {"Name": "ClusterIdentifier", "Value": cluster}
    alarms = {
        "all": ([cid], 0.5, "GreaterThanThreshold"),
        "leader": ([cid, {"Name": "NodeID", "Value": "Leader"}], 1.0, "LessThanThreshold"),
        "shared": ([cid, {"Name": "NodeID", "Value": "Shared"}], 1.0, "LessThanThreshold"),
    }
    names = {k: f"{cluster}-HealthStatus-{k.capitalize()}" for k in alarms}
    # The Shared twin proves NodeID-dimensioned alarms evaluate; 60 s periods fit the deadline.
    for key, (dims, threshold, op) in alarms.items():
        cw.put_metric_alarm(
            AlarmName=names[key], Namespace="AWS/Redshift", MetricName="HealthStatus",
            Dimensions=dims, Statistic="Average", Period=60, EvaluationPeriods=1,
            DatapointsToAlarm=1, Threshold=threshold, ComparisonOperator=op, ActionsEnabled=False,
        )
        ctx.on_cleanup(lambda n=names[key]: cw.delete_alarms(AlarmNames=[n]))

    def states() -> dict:
        found = cw.describe_alarms(AlarmNames=sorted(names.values()))["MetricAlarms"]
        by_name = {a["AlarmName"]: a["StateValue"] for a in found}
        return {k: by_name.get(n) for k, n in names.items()}

    got = _poll(states, lambda s: (s["all"], s["shared"]) == ("ALARM", "OK"),
                timeout_s=_CLUSTER_DEADLINE_S, interval_s=20,
                description="the cluster-wide alarm in ALARM and the Shared twin OK")
    assert got == {"all": "ALARM", "leader": "INSUFFICIENT_DATA", "shared": "OK"}, (
        f"once both controls have evaluated the leader alarm must still have no data: {got!r}"
    )
    history = []
    for page in cw.get_paginator("describe_alarm_history").paginate(
            AlarmName=names["leader"], HistoryItemType="StateUpdate"):
        history.extend(json.loads(i["HistoryData"]) for i in page.get("AlarmHistoryItems", []))
    assert history == [], f"the leader alarm should never have transitioned, history {history!r}"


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
    """Request the delete, retrying while the cluster is busy, then poll to ClusterNotFound.

    Returns "gone" or the last status seen."""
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
        time.sleep(15)
    last = None
    while time.monotonic() < deadline:
        try:
            last = rs.describe_clusters(ClusterIdentifier=cluster)["Clusters"][0]["ClusterStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ClusterNotFound":
                return "gone"
            raise
        time.sleep(15)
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
