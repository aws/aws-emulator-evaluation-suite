"""refarch-sftp-alarm-with-no-actions-records-no-action-history-on-transition."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sftp-alarm-with-no-actions-records-no-action-history-on-transition"
GROUP = "environment-fidelity"
SERVICES = ['cloudwatch']

#: Measured: the first evaluation lands in ~90 s. Generous, and > 300 s so the wrapper follows.
_ALARM_STATE_DEADLINE_S = 420.0


# timing:real-time — metric: 30 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/AlarmThatSendsEmail.html
@tags("axis:negative-delivery", "concern:metrics", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """An alarm with no AlarmActions transitions to ALARM but records no Action history item.

    The Action history is what the alarm HANDED to a target, so its emptiness over a transition
    that demonstrably happened (the StateUpdate control) proves nothing was notified.
    """
    name = _make_alarm(ctx, _namespace(ctx), TreatMissingData="breaching")
    got = _await_state(ctx, name, "ALARM", deadline_s=_ALARM_STATE_DEADLINE_S)
    assert got["AlarmActions"] == [], (
        f"the alarm under test has actions attached ({got['AlarmActions']!r}); the claim is about "
        f"an alarm with none"
    )

    # The control: the transition really happened, so the absence below is about the actions.
    # Exactly one transition, the evaluator's first: a fresh alarm starts INSUFFICIENT_DATA and
    # breaching missing data moves it to ALARM, once.
    history = _transitions(ctx, name)
    assert history == [("INSUFFICIENT_DATA", "ALARM")], (
        f"the control failed: the alarm reports StateValue {got['StateValue']!r} and recorded "
        f"StateUpdate transitions {history!r}, expected exactly [('INSUFFICIENT_DATA', 'ALARM')]"
    )

    items: list[dict] = []
    pages = ctx.client("cloudwatch").get_paginator("describe_alarm_history").paginate(
        AlarmName=name, HistoryItemType="Action")
    for page in pages:
        items.extend(page.get("AlarmHistoryItems") or [])
    assert items == [], (
        f"the alarm recorded {len(items)} action item(s) despite having no actions: {items!r}. An "
        f"Action history entry means the alarm handed a notification to a target, and there is no "
        f"target to hand it to"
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
    cw.put_metric_alarm(
        Tags=[{"Key": "sim2real-behavioral", "Value": "refarch-sftp-alarm-with-no-actions"}],
        **params)
    # DeleteAlarms is idempotent on a missing name, so a failure here is real and must raise.
    ctx.on_cleanup(lambda: ctx.client("cloudwatch").delete_alarms(AlarmNames=[name]))
    return name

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

def _transitions(ctx, name: str) -> list[tuple[str, str]]:
    """Every state transition the alarm recorded as (old, new) StateValues, oldest first. COUNTED,
    never assumed, and read from HistoryData rather than the free-text HistorySummary.

    Paginated and filtered to StateUpdate: the history is append-only and mixes item types, and the
    alarm's own `StateValue` cannot distinguish "evaluated twice" from "never moved".
    """
    items: list[dict] = []
    pages = ctx.client("cloudwatch").get_paginator("describe_alarm_history").paginate(
        AlarmName=name, HistoryItemType="StateUpdate")
    for page in pages:
        items.extend(page.get("AlarmHistoryItems") or [])
    items.sort(key=lambda i: i["Timestamp"])
    out = []
    for i in items:
        data = json.loads(i["HistoryData"])
        out.append((data["oldState"]["stateValue"], data["newState"]["stateValue"]))
    return out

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
