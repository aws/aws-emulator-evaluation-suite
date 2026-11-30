"""get-metric-data-if-true-branch-missing-point-is-zero."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-if-true-branch-missing-point-is-zero"
GROUP = "metric-math"
SERVICES = ['cloudwatch']

_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """IF(m1 > 10, m2, 5) yields 0 where the condition holds but m2 has no datapoint, never a gap.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/using-metric-math.html
    """
    cw = ctx.client("cloudwatch")
    ns = ctx.unique_name("sim2real-ifzero-") + "/Api"
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=6)
    cw.put_metric_data(Namespace=ns, MetricData=[
        {"MetricName": "Load", "Value": 30.0, "Timestamp": start},
        {"MetricName": "Backlog", "Value": 20.0, "Timestamp": start},
        {"MetricName": "Load", "Value": 20.0, "Timestamp": start + timedelta(minutes=1)},
        {"MetricName": "Load", "Value": 0.0, "Timestamp": start + timedelta(minutes=2)},
    ])
    end = start + timedelta(minutes=3)
    base = [_stat("m1", ns, "Load"), _stat("m2", ns, "Backlog")]
    _poll(lambda: _series(cw, [{**q, "ReturnData": True} for q in base], start, end),
          lambda s: s["m1"][1] == [30.0, 20.0, 0.0] and s["m2"][1] == [20.0],
          description="the Load and Backlog datapoints readable")
    got = _series(cw, base + [{"Id": "pick", "Expression": "IF(m1 > 10, m2, 5)"}], start, end)["pick"]
    assert got[1] == [20.0, 0.0, 5.0], (
        f"expected [m2=20, 0 for the true-but-missing m2 point, 5 for the false point], got {got[1]!r}"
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
