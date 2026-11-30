"""get-metric-data-trimmed-statistics-withheld-for-negative-values."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-trimmed-statistics-withheld-for-negative-values"
GROUP = "metric-aggregation"
SERVICES = ['cloudwatch']

_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """Percentile, trimmed-mean, winsorized-mean and IQM are unavailable once a series holds a negative value.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/Statistics-definitions.html
    """
    cw = ctx.client("cloudwatch")
    ns = ctx.unique_name("sim2real-negstat-") + "/Ledger"
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=4)
    cw.put_metric_data(Namespace=ns, MetricData=[
        {"MetricName": "Delta", "Values": [-1.0, 2.0, 3.0], "Timestamp": start},
        {"MetricName": "Gain", "Values": [1.0, 2.0, 3.0], "Timestamp": start},
    ])
    end = start + timedelta(minutes=1)
    stats = {"p": "p50", "tm": "tm90", "wm": "wm90", "iqm": "IQM"}
    _poll(lambda: _series(cw, [_stat("s", ns, "Delta", return_data=True)], start, end)["s"][1],
          lambda v: v == [4.0], description="the Delta sum readable")
    positive = _series(cw, [_stat(k, ns, "Gain", stat=s, return_data=True) for k, s in stats.items()], start, end)
    assert all(len(positive[k][1]) == 1 for k in stats), (
        f"an all-positive series must yield every statistic, got {positive!r}"
    )
    negative = _series(cw, [_stat(k, ns, "Delta", stat=s, return_data=True) for k, s in stats.items()], start, end)
    assert {k: v[1] for k, v in negative.items()} == {k: [] for k in stats}, (
        f"a series holding -1 must yield none of {sorted(stats.values())}, got "
        f"{ {k: v[1] for k, v in negative.items()}!r}"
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
