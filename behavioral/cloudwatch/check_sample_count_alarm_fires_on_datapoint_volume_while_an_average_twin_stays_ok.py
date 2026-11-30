"""sample-count-alarm-fires-on-datapoint-volume-while-an-average-twin-stays-ok."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sample-count-alarm-fires-on-datapoint-volume-while-an-average-twin-stays-ok"
GROUP = "evaluation"
SERVICES = ["cloudwatch"]

#: Real AWS evaluates a 60 s alarm within a few minutes; this is the ceiling to FAIL at.
_EVAL_DEADLINE_S = 300
#: Samples per PutMetricData call; every per-minute SampleCount is a multiple of it.
_BATCH = 5


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/AlarmThatSendsEmail.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:metrics", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """An alarm on Statistic=SampleCount grades how many datapoints arrived, not their value: five
    healthy HealthStatus=1.0 samples per write drive it to ALARM while an Average twin stays OK.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/cloudwatch_concepts.html#Statistic
    """
    cw = ctx.client("cloudwatch")
    cluster = ctx.unique_name("sim2real-rshealth-")
    namespace = f"{cluster}/Redshift"
    dims = [{"Name": "ClusterIdentifier", "Value": cluster}]
    count, avg = f"{cluster}-HealthStatus-SampleCount", f"{cluster}-HealthStatus-Average"
    for name, stat in ((count, "SampleCount"), (avg, "Average")):
        cw.put_metric_alarm(
            AlarmName=name, Namespace=namespace, MetricName="HealthStatus", Dimensions=dims,
            Statistic=stat, Period=60, EvaluationPeriods=1, DatapointsToAlarm=1,
            Threshold=2.0, ComparisonOperator="GreaterThanThreshold", ActionsEnabled=False,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(lambda n=name: cw.delete_alarms(AlarmNames=[n]), "ResourceNotFound"))

    def publish_and_read():
        now = datetime.now(timezone.utc)
        cw.put_metric_data(Namespace=namespace, MetricData=[{
            "MetricName": "HealthStatus", "Dimensions": dims, "Value": 1.0, "Timestamp": now}
            for _ in range(_BATCH)])
        found = cw.describe_alarms(AlarmNames=[count, avg])["MetricAlarms"]
        return {a["AlarmName"]: a["StateValue"] for a in found}

    states = _poll(publish_and_read, lambda s: s == {count: "ALARM", avg: "OK"},
                   timeout_s=_EVAL_DEADLINE_S, interval_s=15,
                   description="the SampleCount alarm in ALARM and the Average twin OK")
    assert states == {count: "ALARM", avg: "OK"}, f"alarm states {states!r}"

    def last_reason(name, state):
        items = [d for d in _state_updates(cw, name) if d["newState"]["stateValue"] == state]
        return (items[-1]["newState"].get("stateReasonData") or {}) if items else None

    fired = _poll(lambda: last_reason(count, "ALARM"), lambda r: r is not None, timeout_s=120,
                  interval_s=5, description="the SampleCount alarm's ALARM transition in history")
    recent = fired.get("recentDatapoints")
    assert fired.get("statistic") == "SampleCount" and isinstance(recent, list) and len(recent) == 1, (
        f"the ALARM transition should be graded on one SampleCount datapoint, got {fired!r}"
    )
    assert recent[0] > 2.0 and recent[0] % _BATCH == 0, (
        f"the graded SampleCount {recent[0]!r} should be a multiple of the {_BATCH}-sample batch "
        f"and over the 2.0 threshold; a value of 1.0 means the value was graded, not the volume"
    )
    healthy = _poll(lambda: last_reason(avg, "OK"), lambda r: r is not None, timeout_s=120,
                    interval_s=5, description="the Average twin's OK transition in history")
    assert healthy.get("recentDatapoints") == [1.0], (
        f"the Average twin should be graded on the value 1.0, got {healthy!r}"
    )


def _state_updates(cw, name: str) -> list[dict]:
    """Every StateUpdate history item's parsed HistoryData, oldest first."""
    out = []
    for page in cw.get_paginator("describe_alarm_history").paginate(
            AlarmName=name, HistoryItemType="StateUpdate", ScanBy="TimestampAscending"):
        out.extend(json.loads(i["HistoryData"]) for i in page["AlarmHistoryItems"])
    return out


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition"):
    """Bounded poll; raises AssertionError quoting the last observation."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
