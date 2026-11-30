"""metric-math-alarm-treat-missing-data-breaching-fires-on-no-data-while-not-breaching-resolves-ok."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-math-alarm-treat-missing-data-breaching-fires-on-no-data-while-not-breaching-resolves-ok"
GROUP = "metrics-and-alarms"
SERVICES = ["cloudwatch"]

#: A ceiling for the evaluator to settle a 60 s alarm; never asserted as a latency.
_ALARM_DEADLINE_S = 600


# timing:real-time — metric: 111 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/AlarmThatSendsEmail.html
@tags("axis:happy-path", "cap:c4", "concern:metrics", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """A metric-math alarm over a never-published metric honours TreatMissingData like a plain alarm:
    breaching goes to ALARM and notBreaching to OK, so an expression alarm on a silent target still pages.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/AlarmThatSendsEmail.html#alarms-and-missing-data
    """
    cw = ctx.client("cloudwatch")
    tok = ctx.unique_name("sim2real-albos-")
    namespace = ctx.unique_name("Sim2RealMathMissing")  # never written to
    dims = [{"Name": "TargetGroup", "Value": f"targetgroup/{tok}/0000000000000000"},
            {"Name": "LoadBalancer", "Value": f"app/{tok}/0000000000000000"}]
    metrics = [
        {"Id": "m1", "ReturnData": False, "MetricStat": {
            "Metric": {"Namespace": namespace, "MetricName": "UnHealthyHostCount", "Dimensions": dims},
            "Period": 60, "Stat": "Maximum"}},
        {"Id": "e1", "Expression": "m1 * 2", "Label": "weighted unhealthy hosts", "ReturnData": True},
    ]
    names = {"breaching": f"{tok}-math-breaching", "notBreaching": f"{tok}-math-not-breaching"}
    for policy, name in names.items():
        cw.put_metric_alarm(
            AlarmName=name, Metrics=metrics, EvaluationPeriods=2, DatapointsToAlarm=2,
            Threshold=0.0, ComparisonOperator="GreaterThanThreshold", TreatMissingData=policy,
            ActionsEnabled=False, Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(lambda n=name: cw.delete_alarms(AlarmNames=[n]), "ResourceNotFound"))

    stored = {p: _alarm(cw, n) for p, n in names.items()}
    for policy, alarm in stored.items():
        assert alarm.get("TreatMissingData") == policy and [m["Id"] for m in alarm["Metrics"]] == ["m1", "e1"], (
            f"the {policy} math alarm read back TreatMissingData={alarm.get('TreatMissingData')!r} "
            f"Metrics={alarm.get('Metrics')!r}"
        )

    got = _poll(lambda: {p: _alarm(cw, n)["StateValue"] for p, n in names.items()},
                lambda s: "INSUFFICIENT_DATA" not in s.values(), timeout_s=_ALARM_DEADLINE_S,
                interval_s=10, description="both math alarms leaving INSUFFICIENT_DATA")
    assert got == {"breaching": "ALARM", "notBreaching": "OK"}, (
        f"with no datapoints behind the expression, breaching should fire and notBreaching resolve "
        f"OK, got {got!r}"
    )
    def alarm_items(name):
        return [h for h in _state_updates(cw, name) if h["newState"]["stateValue"] == "ALARM"]

    fired = {"breaching": _poll(lambda: alarm_items(names["breaching"]), bool, timeout_s=120,
                                description="the breaching alarm's ALARM transition in history"),
             "notBreaching": alarm_items(names["notBreaching"])}
    assert len(fired["breaching"]) >= 1 and fired["notBreaching"] == [], (
        f"history should record an ALARM transition for breaching only, got "
        f"{ {p: len(v) for p, v in fired.items()}!r}"
    )

    listed = cw.list_metrics(Namespace=namespace)["Metrics"]
    assert listed == [], f"the namespace this check never wrote to holds metrics {listed!r}"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Bounded poll; raises AssertionError quoting the last observation."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _alarm(cw, name: str) -> dict:
    """The one MetricAlarm named `name`; fails when it is not described exactly once."""
    found = cw.describe_alarms(AlarmNames=[name], AlarmTypes=["MetricAlarm"])["MetricAlarms"]
    assert len(found) == 1, f"alarm {name!r} should be described exactly once, got {found!r}"
    return found[0]


def _state_updates(cw, name: str) -> list[dict]:
    """Every StateUpdate history item's parsed HistoryData, oldest first."""
    out = []
    for page in cw.get_paginator("describe_alarm_history").paginate(
            AlarmName=name, HistoryItemType="StateUpdate", ScanBy="TimestampAscending"):
        out.extend(json.loads(i["HistoryData"]) for i in page["AlarmHistoryItems"])
    return out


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
