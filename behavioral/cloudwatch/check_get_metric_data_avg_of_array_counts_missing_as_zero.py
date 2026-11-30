"""get-metric-data-avg-of-array-counts-missing-as-zero."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-avg-of-array-counts-missing-as-zero"
GROUP = "metric-math"
SERVICES = ['cloudwatch']

_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """AVG([m1, m2]) treats a missing datapoint as 0, so a minute where only m1 reported averages m1/2.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/using-metric-math.html
    """
    cw = ctx.client("cloudwatch")
    ns = ctx.unique_name("sim2real-avgarr-") + "/Fleet"
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=5)
    cw.put_metric_data(Namespace=ns, MetricData=[
        {"MetricName": "Cpu", "Dimensions": [{"Name": "Host", "Value": "a"}], "Value": 30.0, "Timestamp": start},
        {"MetricName": "Cpu", "Dimensions": [{"Name": "Host", "Value": "b"}], "Value": 20.0, "Timestamp": start},
        {"MetricName": "Cpu", "Dimensions": [{"Name": "Host", "Value": "a"}], "Value": 20.0,
         "Timestamp": start + timedelta(minutes=1)},
    ])
    end = start + timedelta(minutes=2)
    base = [_stat("m1", ns, "Cpu", dims=[{"Name": "Host", "Value": "a"}]),
            _stat("m2", ns, "Cpu", dims=[{"Name": "Host", "Value": "b"}])]
    _poll(lambda: _series(cw, [{**q, "ReturnData": True} for q in base], start, end),
          lambda s: s["m1"][1] == [30.0, 20.0] and s["m2"][1] == [20.0],
          description="both hosts' Cpu datapoints readable")
    got = _series(cw, base + [{"Id": "avg", "Expression": "AVG([m1, m2])"}], start, end)["avg"]
    assert got[1] == [25.0, 10.0], (
        f"AVG([m1, m2]) must be (30+20)/2 then (20+0)/2, got {got[1]!r}"
    )


def _stat(qid, ns, name, stat="Sum", dims=None, return_data=False, label=None):
    """A MetricStat query over one minute-resolution series."""
    q = {"Id": qid, "ReturnData": return_data, "MetricStat": {
        "Metric": {"Namespace": ns, "MetricName": name, "Dimensions": dims or []},
        "Period": 60, "Stat": stat}}
    if label is not None:
        q["Label"] = label
    return q


def _series(cw, queries, start, end):
    """GetMetricData results keyed by Id as (timestamps, values), oldest first."""
    res = cw.get_metric_data(MetricDataQueries=queries, StartTime=start, EndTime=end,
                             ScanBy="TimestampAscending")["MetricDataResults"]
    return {r["Id"]: (list(r["Timestamps"]), list(r["Values"])) for r in res}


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
