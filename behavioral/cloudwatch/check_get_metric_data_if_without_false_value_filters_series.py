"""get-metric-data-if-without-false-value-filters-series."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-if-without-false-value-filters-series"
GROUP = "metric-math"
SERVICES = ['cloudwatch']

_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """IF(m1 > 10, m1) with the false value omitted keeps only the datapoints where the condition holds.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/using-metric-math.html
    """
    cw = ctx.client("cloudwatch")
    ns = ctx.unique_name("sim2real-ifone-") + "/Api"
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=6)
    values = [5.0, 20.0, 8.0, 30.0]
    cw.put_metric_data(Namespace=ns, MetricData=[
        {"MetricName": "Latency", "Value": v, "Unit": "Milliseconds", "Timestamp": start + timedelta(minutes=i)}
        for i, v in enumerate(values)
    ])
    base = [_stat("m1", ns, "Latency")]
    end = start + timedelta(minutes=len(values))
    _poll(lambda: _series(cw, [{**base[0], "ReturnData": True}], start, end)["m1"][1],
          lambda v: v == values, description="the four Latency datapoints readable")
    got = _series(cw, base + [{"Id": "slow", "Expression": "IF(m1 > 10, m1)"}], start, end)["slow"]
    want_ts = [start + timedelta(minutes=1), start + timedelta(minutes=3)]
    assert got[1] == [20.0, 30.0], f"IF without a false value must keep only 20 and 30, got {got[1]!r}"
    assert [t.replace(tzinfo=timezone.utc) for t in got[0]] == want_ts, (
        f"the kept datapoints must sit at minutes 1 and 3, got timestamps {got[0]!r}"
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
