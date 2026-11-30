"""get-metric-data-metrics-string-filter-matches-query-ids."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-metrics-string-filter-matches-query-ids"
GROUP = "metric-math"
SERVICES = ['cloudwatch']

_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """METRICS('errors') selects the queries whose Id contains 'errors', whatever their metric names.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/using-metric-math.html
    """
    cw = ctx.client("cloudwatch")
    ns = ctx.unique_name("sim2real-metricsid-") + "/Api"
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=4)
    cw.put_metric_data(Namespace=ns, MetricData=[
        {"MetricName": n, "Value": v, "Unit": "Count", "Timestamp": start}
        for n, v in (("Throttles", 1.0), ("Faults", 2.0), ("Requests", 4.0))
    ])
    end = start + timedelta(minutes=1)
    base = [_stat("errors_throttle", ns, "Throttles"), _stat("errors_fault", ns, "Faults"),
            _stat("req", ns, "Requests")]
    _poll(lambda: _series(cw, [{**q, "ReturnData": True} for q in base], start, end),
          lambda s: [s[q["Id"]][1] for q in base] == [[1.0], [2.0], [4.0]],
          description="the three counters readable")
    by_id = _series(cw, base + [{"Id": "e", "Expression": 'SUM(METRICS("errors"))'}], start, end)["e"]
    assert by_id[1] == [3.0], (
        f"METRICS(\"errors\") must sum the two queries whose Id contains 'errors' (1+2), got {by_id[1]!r}"
    )
    by_name = _series(cw, base + [{"Id": "e", "Expression": 'SUM(METRICS("Requests"))'}], start, end)["e"]
    assert by_name[1] == [], (
        f"no query Id contains 'Requests', so the sum must be empty, got {by_name[1]!r}"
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
