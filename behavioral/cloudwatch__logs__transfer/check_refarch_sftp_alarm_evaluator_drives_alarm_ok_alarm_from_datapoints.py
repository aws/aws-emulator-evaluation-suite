"""refarch-sftp-alarm-evaluator-drives-alarm-ok-alarm-from-datapoints."""

from __future__ import annotations

import datetime
import json
import time

from behavioral_harness import tags

CHECK = "refarch-sftp-alarm-evaluator-drives-alarm-ok-alarm-from-datapoints"
GROUP = "environment-fidelity"
SERVICES = ['cloudwatch']

#: Measured on real AWS: 90.5 s to the first evaluation, 60.3 s to OK, 120.6 s back to ALARM. The
#: deadline is per transition and generous, and being > 300 s is also what lifts this suite's
#: re-validation wrapper to 1800 s.
_ALARM_STATE_DEADLINE_S = 420.0


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/AlarmThatSendsEmail.html
@tags("axis:happy-path", "concern:metrics", "plane:data", "dp:api", "timing:real-time")
def run(ctx) -> None:
    """The alarm EVALUATOR moves the state in both directions off datapoints, never off a manual update.

    `TreatMissingData=breaching` makes OK reachable only by evaluating real datapoints below the
    threshold, so the recovery direction is gradeable, not just the breach.
    """
    namespace = _namespace(ctx)
    cw = ctx.client("cloudwatch")
    name = _make_alarm(ctx, namespace, TreatMissingData="breaching")

    # 1. missing data is breaching, so the evaluator's first verdict is ALARM.
    _await_state(ctx, name, "ALARM", deadline_s=_ALARM_STATE_DEADLINE_S)

    # 2. healthy datapoints below the threshold: OK is now reachable ONLY by evaluating them.
    now = datetime.datetime.now(datetime.timezone.utc)
    cw.put_metric_data(Namespace=namespace, MetricData=[
        {"MetricName": "SftpErrors", "Value": 0.0,
         "Timestamp": now - datetime.timedelta(seconds=30 * k)} for k in range(6)])
    healthy = _await_state(ctx, name, "OK", deadline_s=_ALARM_STATE_DEADLINE_S)
    reason = json.loads(healthy["StateReasonData"])
    assert reason["threshold"] == 1.0 and reason["statistic"] == "Sum", (
        f"the OK verdict's reason data reports threshold={reason.get('threshold')!r} "
        f"statistic={reason.get('statistic')!r}, not the alarm's declared 1.0 / Sum: {reason!r}"
    )
    assert reason["evaluatedDatapoints"] and all(
            d["value"] < 1.0 for d in reason["evaluatedDatapoints"]), (
        f"the OK verdict names evaluated datapoints {reason.get('evaluatedDatapoints')!r}; every "
        f"one must be below the threshold, which is what proves the state was COMPUTED rather than "
        f"defaulted"
    )

    # 3. a breaching datapoint: back to ALARM, and the reason names the value that crossed.
    cw.put_metric_data(Namespace=namespace, MetricData=[
        {"MetricName": "SftpErrors", "Value": 3.0,
         "Timestamp": datetime.datetime.now(datetime.timezone.utc)}])
    breached = _await_state(ctx, name, "ALARM", deadline_s=_ALARM_STATE_DEADLINE_S)
    crossed = json.loads(breached["StateReasonData"])
    assert any(d["value"] >= 1.0 for d in crossed["evaluatedDatapoints"]), (
        f"the ALARM verdict evaluated {crossed.get('evaluatedDatapoints')!r}, none of which crosses "
        f"the threshold of 1.0"
    )

    # The transitions are COUNTED from the history, never assumed from the final state.
    history = _transitions(ctx, name)
    assert len(history) == 3, (
        f"the alarm recorded {len(history)} state transitions, expected exactly 3: {history!r}. The "
        f"final StateValue alone cannot distinguish an evaluator that moved three times from one "
        f"that never moved"
    )
    assert history == ["Alarm updated from INSUFFICIENT_DATA to ALARM",
                       "Alarm updated from ALARM to OK",
                       "Alarm updated from OK to ALARM"], (
        f"the recorded transitions are {history!r}; the directions and their order are the evidence "
        f"that both edges of the threshold were evaluated"
    )

def _namespace(ctx) -> str:
    """A tokenised metric namespace.

    SftpErrors is published into the literal namespace `SFTP/Transfer`. The METRIC
    NAME is the part the derivation depends on and is kept verbatim; the namespace is tokenised
    because it is account-and-region scoped shared state, and two runs publishing into one
    namespace would read each other's datapoints as their own.
    """
    return "SFTP/Transfer/" + ctx.unique_name("sim2real-refarch-sftp-")

def _make_alarm(ctx, namespace: str, **overrides) -> str:
    """The alarm: Sum of SftpErrors >= 1 over one period, with NO actions attached."""
    cw = ctx.client("cloudwatch")
    name = ctx.unique_name("sim2real-refarch-sftp-alarm-")
    params = {
        "AlarmName": name,
        "AlarmDescription": "Alarm when SFTP transfer errors exceed threshold",
        "MetricName": "SftpErrors",
        "Namespace": namespace,
        "Statistic": "Sum",
        "Period": 60,
        "EvaluationPeriods": 1,
        "Threshold": 1.0,
        "ComparisonOperator": "GreaterThanOrEqualToThreshold",
        "TreatMissingData": "notBreaching",
    }
    params.update(overrides)
    cw.put_metric_alarm(**params)
    ctx.on_cleanup(lambda: _drop_alarm(ctx, name))
    return name

def _drop_alarm(ctx, name: str) -> None:
    """delete_alarms is already idempotent, so any ClientError here is a real failure and must raise."""
    ctx.client("cloudwatch").delete_alarms(AlarmNames=[name])

def _alarm(ctx, name: str) -> dict:
    """The one alarm, read through the paginator: the account is shared and page one is not the answer."""
    for page in ctx.client("cloudwatch").get_paginator("describe_alarms").paginate(
            AlarmNames=[name]):
        for item in page.get("MetricAlarms") or []:
            if item["AlarmName"] == name:
                return item
    raise AssertionError(f"alarm {name!r} is not reported by DescribeAlarms at all")

def _await_state(ctx, name: str, want: str, *, deadline_s: float) -> dict:
    """Poll the alarm to *want*. The EVALUATOR is what this waits on, not a manual state update."""
    return _poll(lambda: _alarm(ctx, name), lambda a: a["StateValue"] == want,
                 timeout_s=deadline_s, interval_s=10.0,
                 description=f"alarm {name} evaluated to {want}")

def _transitions(ctx, name: str) -> list[str]:
    """Every state transition the alarm recorded, oldest first. COUNTED, never assumed.

    Paginated and filtered to StateUpdate: the history is append-only and mixes item types, and the
    alarm's own `StateValue` cannot distinguish "evaluated twice" from "never moved".
    """
    items: list[dict] = []
    pages = ctx.client("cloudwatch").get_paginator("describe_alarm_history").paginate(
        AlarmName=name, HistoryItemType="StateUpdate")
    for page in pages:
        items.extend(page.get("AlarmHistoryItems") or [])
    items.sort(key=lambda i: i["Timestamp"])
    return [i["HistorySummary"] for i in items]

def _poll(probe, predicate, *, timeout_s=180.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
