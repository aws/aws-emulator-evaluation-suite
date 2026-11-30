"""refarch-sftp-set-alarm-state-records-a-manual-update-the-evaluator-overrides."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "refarch-sftp-set-alarm-state-records-a-manual-update-the-evaluator-overrides"
GROUP = "environment-fidelity"
SERVICES = ["cloudwatch"]

#: Measured: the first evaluation lands in ~90 s and a further one within one period after it.
#: Generous, and > 300 s so the suite's re-validation wrapper follows.
_ALARM_STATE_DEADLINE_S = 420.0


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_SetAlarmState.html
@tags("axis:happy-path", "concern:metrics", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """SetAlarmState's manual state and reason are overridden by the evaluator; a sibling alarm whose
    TreatMissingData is 'ignore' holds an identical manual override unchanged over the same window,
    which rules out a generic timer expiring any override rather than a genuine re-evaluation.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_SetAlarmState.html
    """
    cw = ctx.client("cloudwatch")
    namespace = "SFTP/Transfer/" + ctx.unique_name("sim2real-refarch-sftp-")
    name = _make_alarm(ctx, namespace, "SftpErrors", "sim2real-refarch-sftp-alarm-",
                       TreatMissingData="breaching")
    hold_name = _make_alarm(ctx, namespace, "SftpErrorsHold", "sim2real-refarch-sftp-hold-",
                            TreatMissingData="ignore")

    # The evaluated baseline, reached with no manual intervention at all.
    evaluated = _poll(lambda: _alarm(ctx, name), lambda a: a["StateValue"] == "ALARM",
                      timeout_s=_ALARM_STATE_DEADLINE_S, interval_s=10.0,
                      description=f"alarm {name} evaluated to ALARM")
    assert "StateReasonData" in evaluated, (
        f"the evaluated ALARM carries no StateReasonData: {sorted(evaluated)!r}. That document is "
        f"the evaluator's record of what it read, and the whole check turns on telling it apart from "
        f"a state nobody evaluated"
    )
    # 'ignore' never evaluates away from the pre-evaluation default while no data ever arrives.
    hold_baseline = _alarm(ctx, hold_name)
    assert hold_baseline["StateValue"] == "INSUFFICIENT_DATA", (
        f"the never-fed 'ignore' alarm {hold_name} reports {hold_baseline['StateValue']!r} with no "
        f"evaluation at all; it must start and stay INSUFFICIENT_DATA until this check forces it"
    )

    reason = "sim2real manual update: no evaluation happened"
    cw.set_alarm_state(AlarmName=name, StateValue="OK", StateReason=reason)
    cw.set_alarm_state(AlarmName=hold_name, StateValue="OK", StateReason=reason)
    manual = _alarm(ctx, name)
    assert manual["StateValue"] == "OK", (
        f"SetAlarmState left the alarm in {manual['StateValue']!r}; the manual state must be "
        f"visible immediately, which is exactly why it is a poor proxy for evaluation"
    )
    assert manual["StateReason"] == reason, (
        f"the alarm reports StateReason {manual['StateReason']!r}, not the caller-supplied "
        f"{reason!r} — a manual update carries the caller's words verbatim, unlike an evaluated one"
    )

    # The manual update is a transition in its own right: it is recorded, not merely reflected.
    history = _transitions(ctx, name)
    assert history[:2] == ["Alarm updated from INSUFFICIENT_DATA to ALARM",
                           "Alarm updated from ALARM to OK"], (
        f"the recorded transitions begin {history[:2]!r}; the evaluated ALARM and the manual OK must "
        f"both appear, in that order"
    )

    # THE claim: with no datapoint changed, the evaluator reverts the manual state AND its reason.
    reverted = _poll(lambda: _alarm(ctx, name),
                     lambda a: a["StateValue"] == "ALARM" and a["StateReason"] != reason,
                     timeout_s=_ALARM_STATE_DEADLINE_S, interval_s=10.0,
                     description=f"the evaluator overrode the manual state on {name}")
    assert reverted["StateReason"] != reason, (
        f"the alarm still reports the manual reason {reverted['StateReason']!r}; the evaluator must "
        f"replace it, because the manual update recorded no evaluation for it to describe"
    )
    assert "StateReasonData" in reverted, (
        f"the reverted ALARM carries no StateReasonData: {sorted(reverted)!r} — the override is an "
        f"evaluation and must produce the evaluator's record"
    )
    data = json.loads(reverted["StateReasonData"])
    assert data["threshold"] == 1.0 and data["statistic"] == "Sum", (
        f"the override's reason data reports threshold={data.get('threshold')!r} "
        f"statistic={data.get('statistic')!r}, not the alarm's declared 1.0 / Sum: {data!r}"
    )
    after = _transitions(ctx, name)
    assert after[2:] == ["Alarm updated from OK to ALARM"], (
        f"the transitions after the manual update are {after[2:]!r}; exactly one evaluated override "
        f"must follow it, and it must move the state back"
    )

    # THE control: an identical manual override, on an alarm the evaluator never revisits because it
    # never gets data AND treats absence as "keep what you have", holds — unreverted — over the same
    # elapsed window. If something merely expired overrides on a timer, this would revert too.
    held = _alarm(ctx, hold_name)
    assert held["StateValue"] == "OK", (
        f"the 'ignore' alarm {hold_name} reports {held['StateValue']!r}; it must still hold the "
        f"manual OK, because 'ignore' never re-evaluates an absent datapoint away from it. If the "
        f"main alarm's revert above were a generic expiry rather than real evaluation, this control "
        f"would revert too"
    )
    assert held["StateReason"] == reason, (
        f"the 'ignore' alarm's StateReason is {held['StateReason']!r}, expected the unchanged "
        f"{reason!r} — nothing re-explained a state nothing re-evaluated"
    )
    hold_history = _transitions(ctx, hold_name)
    assert hold_history == ["Alarm updated from INSUFFICIENT_DATA to OK"], (
        f"the 'ignore' alarm's transitions are {hold_history!r}; only the manual update may appear — "
        f"a self-transition would mean something re-evaluated and re-wrote the same state"
    )


def _make_alarm(ctx, namespace: str, metric_name: str, name_prefix: str, **overrides) -> str:
    """Create a never-fed alarm on *metric_name* within *namespace* and register its teardown."""
    cw = ctx.client("cloudwatch")
    name = ctx.unique_name(name_prefix)
    params = {
        "AlarmName": name,
        "AlarmDescription": "Alarm when SFTP transfer errors exceed threshold",
        "MetricName": metric_name,
        "Namespace": namespace,
        "Statistic": "Sum",
        "Period": 60,
        "EvaluationPeriods": 1,
        "Threshold": 1.0,
        "ComparisonOperator": "GreaterThanOrEqualToThreshold",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    params.update(overrides)
    cw.put_metric_alarm(**params)
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[name]))
    return name


def _alarm(ctx, name: str) -> dict:
    """The one alarm, read through the paginator: the account is shared and page one is not the answer."""
    for page in ctx.client("cloudwatch").get_paginator("describe_alarms").paginate(
            AlarmNames=[name]):
        for item in page.get("MetricAlarms") or []:
            if item["AlarmName"] == name:
                return item
    raise AssertionError(f"alarm {name!r} is not reported by DescribeAlarms at all")


def _transitions(ctx, name: str) -> list[str]:
    """Every state transition the alarm recorded, oldest first. COUNTED, never assumed."""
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
