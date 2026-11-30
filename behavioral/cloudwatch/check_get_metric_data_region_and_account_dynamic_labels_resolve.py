"""get-metric-data-region-and-account-dynamic-labels-resolve."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-region-and-account-dynamic-labels-resolve"
GROUP = "metric-aggregation"
SERVICES = ['cloudwatch']

_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """${PROP('Region')} and ${PROP('AccountId')} labels render the metric's Region and account id.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/graph-dynamic-labels.html
    """
    cw = ctx.client("cloudwatch")
    ns = ctx.unique_name("sim2real-dynprop-") + "/Billing"
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=4)
    cw.put_metric_data(Namespace=ns, MetricData=[
        {"MetricName": "Orders", "Value": 2.0, "Unit": "Count", "Timestamp": start}])
    query = _stat("o", ns, "Orders", return_data=True, label="${PROP('Region')}:${PROP('AccountId')}")

    def fetch():
        res = cw.get_metric_data(MetricDataQueries=[query], StartTime=start - timedelta(minutes=2),
                                 EndTime=start + timedelta(minutes=2))["MetricDataResults"]
        return res[0]

    got = _poll(fetch, lambda r: r["Values"] == [2.0], description="the Orders datapoint readable")
    want = f"{ctx.region}:{ctx.account}"
    assert got["Label"] == want, f"expected the label to render {want!r}, got {got['Label']!r}"


def _stat(qid, ns, name, stat="Sum", dims=None, return_data=False, label=None):
    """A MetricStat query over one minute-resolution series."""
    q = {"Id": qid, "ReturnData": return_data, "MetricStat": {
        "Metric": {"Namespace": ns, "MetricName": name, "Dimensions": dims or []},
        "Period": 60, "Stat": stat}}
    if label is not None:
        q["Label"] = label
    return q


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
