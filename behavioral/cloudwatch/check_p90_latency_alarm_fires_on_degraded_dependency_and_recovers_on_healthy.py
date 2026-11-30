"""p90-latency-alarm-fires-on-degraded-dependency-and-recovers-on-healthy."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "p90-latency-alarm-fires-on-degraded-dependency-and-recovers-on-healthy"
GROUP = "environment-fidelity"
SERVICES = ["cloudwatch"]

_PERIOD = 10          # high resolution, so three periods fit a T0 budget
_N = 3                # the scenario alarm's EvaluationPeriods
_THRESHOLD = 15000.0
_DEGRADED = 19500.0   # internal ~1.6 s + a ~18-20 s dependency call
_HEALTHY = 4600.0     # internal ~1.6 s + a ~2-4.5 s dependency call


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:metrics", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A p90, 3-of-3 latency alarm reaches ALARM only once every evaluated period breaches, and
    recovers to OK on a single healthy period. The history record names the transition, the p90
    statistic, period, threshold and evaluated datapoints -- a real evaluator's own values."""
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-flint-") + "/Flint"
    dims = _dims("FrameQuartzLag")
    name = ctx.unique_name("sim2real-service-latency-")
    cw.put_metric_alarm(
        Tags=_TAGS, AlarmName=name, Namespace=namespace, MetricName="Time", Dimensions=dims,
        ExtendedStatistic="p90", Period=_PERIOD, EvaluationPeriods=_N, Threshold=_THRESHOLD,
        ComparisonOperator="GreaterThanThreshold", TreatMissingData="notBreaching",
        Unit="Milliseconds", ActionsEnabled=False)
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[name]))

    written: dict[datetime, float] = {}

    def publish(value):
        def _go():
            epoch = int(time.time())
            now = datetime.fromtimestamp(epoch - epoch % _PERIOD, tz=timezone.utc)
            for i in range(_N):
                b = now - timedelta(seconds=_PERIOD * i)
                if b not in written:        # one datum per period, never mixed
                    cw.put_metric_data(Namespace=namespace, MetricData=[
                        {"MetricName": "Time", "Dimensions": dims, "Timestamp": b, "Value": value,
                         "Unit": "Milliseconds", "StorageResolution": 1}])
                    written[b] = value
        return _go

    fired = _drive(publish(_DEGRADED), lambda: _alarm(cw, name)["StateValue"],
                   lambda s: s == "ALARM", what="the alarm reaching ALARM on degraded samples")
    assert fired == "ALARM", f"alarm state {fired!r}"
    rec = _transition_into(cw, name, "ALARM")
    rd = rec["newState"]["stateReasonData"]
    assert (rd["statistic"], rd["period"], rd["threshold"]) == ("p90", _PERIOD, _THRESHOLD), (
        f"the ALARM transition should cite p90 / {_PERIOD} s / {_THRESHOLD}, got {rd!r}"
    )
    assert rd["recentDatapoints"] == [_DEGRADED] * _N, (
        f"all {_N} evaluated periods should be the degraded sample {_DEGRADED}, got "
        f"{rd['recentDatapoints']!r}"
    )
    for dp in rd["evaluatedDatapoints"]:
        ts = datetime.strptime(dp["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z")
        assert written.get(ts) == _DEGRADED, (
            f"the evaluator cites {dp!r}, which is not a degraded period this check published"
        )

    # The flag goes back to healthy: every NEW period is healthy, and one is enough to recover.
    recovered = _drive(publish(_HEALTHY), lambda: _alarm(cw, name)["StateValue"],
                       lambda s: s == "OK", what="the alarm returning to OK on healthy samples")
    assert recovered == "OK", f"alarm state {recovered!r}"
    back = _transition_into(cw, name, "OK")
    assert back["oldState"]["stateValue"] == "ALARM", (
        f"the recovery should be an ALARM -> OK transition, got {back['oldState']['stateValue']!r}"
    )
    assert _HEALTHY in back["newState"]["stateReasonData"]["recentDatapoints"], (
        f"the OK transition should cite a healthy sample {_HEALTHY}, got "
        f"{back['newState']['stateReasonData']!r}"
    )


def _transition_into(cw, name, state):
    """The newest StateUpdate history record whose newState is `state` (history lags; poll it)."""
    def items():
        out = []
        for page in cw.get_paginator("describe_alarm_history").paginate(
                AlarmName=name, HistoryItemType="StateUpdate", ScanBy="TimestampDescending"):
            out.extend(json.loads(i["HistoryData"]) for i in page["AlarmHistoryItems"])
        return [d for d in out if d["newState"]["stateValue"] == state]

    return _poll(items, lambda hits: hits != [], description=f"a StateUpdate into {state}")[0]


def _drive(publish, probe, predicate, *, what):
    """Keep publishing and polling until predicate(probe()); FAIL (never skip) on exhaustion."""
    deadline = time.monotonic() + _POLL_DEADLINE_S
    while True:
        publish()
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} never happened while the check kept publishing; last {last!r}")
        time.sleep(2.0)


#: Every alarm this check creates carries this tag.
_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


def _dims(operation: str) -> list[dict]:
    """The two-dimension identity the scenario's service publishes every Time datum under."""
    return [{"Name": "Camera_name", "Value": "ALL"}, {"Name": "Operation", "Value": operation}]


def _poll(probe, predicate, *, timeout_s=_POLL_DEADLINE_S, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result); FAIL (never skip) naming the last observation."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _alarm(cw, name: str):
    """The one MetricAlarm named `name`, or None. Paginated: the account may hold many alarms."""
    for page in cw.get_paginator("describe_alarms").paginate(
        AlarmNames=[name], AlarmTypes=["MetricAlarm"]
    ):
        for a in page["MetricAlarms"]:
            if a["AlarmName"] == name:
                return a
    return None


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
