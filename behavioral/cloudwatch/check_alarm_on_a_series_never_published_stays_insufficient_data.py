"""alarm-on-a-series-never-published-stays-insufficient-data."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from behavioral_harness import tags

CHECK = "alarm-on-a-series-never-published-stays-insufficient-data"
GROUP = "evaluation"
SERVICES = ["cloudwatch"]

#: Each evaluation round on real AWS lands in about 1-3 minutes; this is the ceiling to FAIL at.
_EVAL_DEADLINE_S = 300


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/AlarmThatSendsEmail.html
@tags("axis:negative-delivery", "cap:c4", "concern:data-plane", "concern:metrics", "dp:api",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A leader-node alarm whose series never receives data stays INSUFFICIENT_DATA while its
    cluster-wide sibling, fed the same publishes, cycles ALARM, OK, ALARM; once the leader's own
    series is finally published, the SAME alarm leaves INSUFFICIENT_DATA for OK.
    """
    cw = ctx.client("cloudwatch")
    cluster = ctx.unique_name("sim2real-rshealth-")
    namespace = f"{cluster}/Redshift"
    cid = {"Name": "ClusterIdentifier", "Value": cluster}
    series = {"all": [cid], "shared": [cid, {"Name": "NodeID", "Value": "Shared"}],
              "leader": [cid, {"Name": "NodeID", "Value": "Leader"}]}
    alarm_all, alarm_leader = f"{cluster}-HealthStatus-All", f"{cluster}-HealthStatus-Leader"
    for name, dims, threshold, op in (
            (alarm_all, series["all"], 0.5, "GreaterThanThreshold"),
            (alarm_leader, series["leader"], 1.0, "LessThanThreshold")):
        cw.put_metric_alarm(
            AlarmName=name, Namespace=namespace, MetricName="HealthStatus", Dimensions=dims,
            Statistic="Average", Period=60, EvaluationPeriods=1, DatapointsToAlarm=1,
            Threshold=threshold, ComparisonOperator=op, ActionsEnabled=False,
            Tags=[{"Key": "sim2real-check", "Value": CHECK}],
        )
        ctx.on_cleanup(lambda n=name: cw.delete_alarms(AlarmNames=[n]))

    def publish_and_read(keys, value=1.0):
        now = datetime.now(timezone.utc)
        cw.put_metric_data(Namespace=namespace, MetricData=[
            {"MetricName": "HealthStatus", "Dimensions": series[k], "Value": value, "Timestamp": now}
            for k in keys])
        found = cw.describe_alarms(AlarmNames=[alarm_all, alarm_leader])["MetricAlarms"]
        return {a["AlarmName"]: a["StateValue"] for a in found}

    single_node = ("all", "shared")
    states = _poll(lambda: publish_and_read(single_node), lambda s: s[alarm_all] == "ALARM",
                   timeout_s=_EVAL_DEADLINE_S, interval_s=15,
                   description="the cluster-wide control alarm evaluating to ALARM")
    assert states == {alarm_all: "ALARM", alarm_leader: "INSUFFICIENT_DATA"}, (
        f"once the control evaluates, the leader alarm must still have no data: {states!r}"
    )
    # The absence window opens only now that the evaluator is proven live. Hold it across two more
    # OBSERVED control evaluations -- the control is driven OK and back to ALARM -- so the window is
    # bounded by evaluations that demonstrably happened, not by a sleep.
    for value, want in ((0.0, "OK"), (1.0, "ALARM")):
        states = _poll(lambda v=value: publish_and_read(single_node, v),
                       lambda s, w=want: s[alarm_all] == w, timeout_s=_EVAL_DEADLINE_S,
                       interval_s=15, description=f"the control alarm re-evaluating to {want}")
        assert states[alarm_leader] == "INSUFFICIENT_DATA", (
            f"the leader alarm moved with no leader datapoints published: {states!r}"
        )
    moved = _state_updates(cw, alarm_leader)
    assert moved == [], f"the leader alarm should have no state transitions, history is {moved!r}"
    control = [d["newState"]["stateValue"] for d in _state_updates(cw, alarm_all)]
    assert control[-3:] == ["ALARM", "OK", "ALARM"], (
        f"the control's history should record the three evaluations just observed, got {control!r}"
    )

    # Repair the one missing thing: publish the leader series. The SAME alarm must now evaluate.
    states = _poll(lambda: publish_and_read(single_node + ("leader",)),
                   lambda s: s[alarm_leader] != "INSUFFICIENT_DATA", timeout_s=_EVAL_DEADLINE_S,
                   interval_s=15, description="the leader alarm evaluating once its series is fed")
    assert states[alarm_leader] == "OK", (
        f"a 1.0 leader datapoint is not below 1.0, so the leader alarm should be OK: {states!r}"
    )


def _state_updates(cw, name: str) -> list[dict]:
    out = []
    for page in cw.get_paginator("describe_alarm_history").paginate(
            AlarmName=name, HistoryItemType="StateUpdate", ScanBy="TimestampAscending"):
        out.extend(json.loads(i["HistoryData"]) for i in page.get("AlarmHistoryItems", []))
    return out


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
