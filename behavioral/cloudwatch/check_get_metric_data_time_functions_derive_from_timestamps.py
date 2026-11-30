"""get-metric-data-time-functions-derive-from-timestamps."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-time-functions-derive-from-timestamps"
GROUP = "metric-math"
SERVICES = ['cloudwatch']

_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """MINUTE, HOUR, DATE, MONTH, YEAR and EPOCH of a series return each timestamp's UTC field.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/using-metric-math.html
    """
    cw = ctx.client("cloudwatch")
    ns = ctx.unique_name("sim2real-timefn-") + "/Batch"
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=4)
    cw.put_metric_data(Namespace=ns, MetricData=[
        {"MetricName": "Runs", "Value": 1.0, "Timestamp": start}])
    end = start + timedelta(minutes=1)
    base = [_stat("m1", ns, "Runs")]
    _poll(lambda: _series(cw, [{**base[0], "ReturnData": True}], start, end)["m1"][1],
          lambda v: v == [1.0], description="the Runs datapoint readable")
    want = {"MINUTE": start.minute, "HOUR": start.hour, "DATE": start.day, "MONTH": start.month,
            "YEAR": start.year, "EPOCH": int(start.timestamp())}
    got = {}
    for fn in want:
        got[fn] = _series(cw, base + [{"Id": "t", "Expression": f"{fn}(m1)"}], start, end)["t"][1]
    assert got == {fn: [float(v)] for fn, v in want.items()}, (
        f"each time function must return the UTC field of {start.isoformat()}, expected {want!r}, got {got!r}"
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
