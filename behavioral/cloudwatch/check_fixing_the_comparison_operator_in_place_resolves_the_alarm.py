"""fixing-the-comparison-operator-in-place-resolves-the-alarm."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from behavioral_harness import tags

CHECK = "fixing-the-comparison-operator-in-place-resolves-the-alarm"
GROUP = "evaluation"
SERVICES = ["cloudwatch"]

#: Each evaluation round lands in about 1-3 minutes; this is the ceiling to FAIL at.
_EVAL_DEADLINE_S = 360


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/AlarmThatSendsEmail.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:metrics", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """Re-putting the firing alarm with LessThanThreshold updates it in place and resolves it to OK,
    and the fixed alarm still fires when HealthStatus drops to 0.
    """
    cw = ctx.client("cloudwatch")
    cluster = ctx.unique_name("sim2real-rshealth-")
    namespace = f"{cluster}/Redshift"  # AWS/Redshift is not writable by PutMetricData
    dims = [{"Name": "ClusterIdentifier", "Value": cluster}]
    name = f"{cluster}-HealthStatus-All"
    spec = dict(AlarmName=name, Namespace=namespace, MetricName="HealthStatus", Dimensions=dims,
                Statistic="Minimum", Period=60, EvaluationPeriods=1, DatapointsToAlarm=1,
                Threshold=0.5, ActionsEnabled=False)
    cw.put_metric_alarm(**spec, ComparisonOperator="GreaterThanThreshold")
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[name]))

    # Minimum lets the 0.0 leg breach in the same minute that already holds 1.0 samples.
    def drive(value: float, want: str, what: str) -> dict:
        def probe():
            cw.put_metric_data(Namespace=namespace, MetricData=[{
                "MetricName": "HealthStatus", "Dimensions": dims, "Value": value,
                "Timestamp": datetime.now(timezone.utc)}])
            return _alarm(cw, name)
        return _poll(probe, lambda a: a["StateValue"] == want, timeout_s=_EVAL_DEADLINE_S,
                     interval_s=2, description=what, ctx=ctx)

    before = drive(1.0, "ALARM", "the misconfigured alarm firing on a healthy HealthStatus")
    assert before["ComparisonOperator"] == "GreaterThanThreshold", before

    cw.put_metric_alarm(**spec, ComparisonOperator="LessThanThreshold")
    listed = cw.describe_alarms(AlarmNamePrefix=name)["MetricAlarms"]
    assert [(a["AlarmName"], a["ComparisonOperator"]) for a in listed] == [
        (name, "LessThanThreshold")], f"the fix should update the one alarm in place, got {listed!r}"
    assert listed[0]["AlarmConfigurationUpdatedTimestamp"] > before["AlarmConfigurationUpdatedTimestamp"], (
        f"the configuration timestamp should advance: {before['AlarmConfigurationUpdatedTimestamp']!r}"
        f" -> {listed[0]['AlarmConfigurationUpdatedTimestamp']!r}"
    )
    updates = _poll(lambda: _history(cw, name, "ConfigurationUpdate"), lambda h: len(h) >= 2,
                    timeout_s=120, interval_s=1, description="create + update in the history", ctx=ctx)
    assert len(updates) == 2, f"expected exactly two ConfigurationUpdate items, got {updates!r}"

    drive(1.0, "OK", "the fixed alarm resolving on the same healthy HealthStatus")
    drive(0.0, "ALARM", "the fixed alarm firing on an unhealthy HealthStatus")

    transitions = _poll(lambda: [(d["oldState"]["stateValue"], d["newState"]["stateValue"])
                                 for d in _history(cw, name, "StateUpdate")],
                        lambda t: t[-2:] == [("ALARM", "OK"), ("OK", "ALARM")], timeout_s=120,
                        interval_s=1, description="fire -> resolve -> fire in the history",
                        ctx=ctx)
    assert transitions[-2:] == [("ALARM", "OK"), ("OK", "ALARM")], transitions


def _alarm(cw, name: str) -> dict:
    found = cw.describe_alarms(AlarmNames=[name])["MetricAlarms"]
    assert len(found) == 1, f"alarm {name!r} should describe exactly once, got {found!r}"
    return found[0]


def _history(cw, name: str, kind: str) -> list[dict]:
    out = []
    for page in cw.get_paginator("describe_alarm_history").paginate(
            AlarmName=name, HistoryItemType=kind, ScanBy="TimestampAscending"):
        out.extend(json.loads(i["HistoryData"]) for i in page.get("AlarmHistoryItems", []))
    return out


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll(probe, predicate, *, ctx, timeout_s=120.0, interval_s=5.0, description="condition"):
    timeout_s = _budget_s(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"{description}: the run budget ended first; not graded")
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
