"""list-metrics-recently-active-keys-off-publication-not-timestamp."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "list-metrics-recently-active-keys-off-publication-not-timestamp"
GROUP = "metric-discovery"
SERVICES = ['cloudwatch']

_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """RecentlyActive=PT3H lists a metric published now even when its only datapoint is stamped 6 hours ago.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_ListMetrics.html
    """
    cw = ctx.client("cloudwatch")
    ns = ctx.unique_name("sim2real-recent-") + "/Backfill"
    now = datetime.now(timezone.utc).replace(microsecond=0)
    cw.put_metric_data(Namespace=ns, MetricData=[
        {"MetricName": "Backfilled", "Value": 1.0, "Timestamp": now - timedelta(hours=6)},
        {"MetricName": "Live", "Value": 1.0, "Timestamp": now},
    ])

    def names(**kw):
        pages = cw.get_paginator("list_metrics").paginate(Namespace=ns, **kw)
        return sorted(m["MetricName"] for p in pages for m in p["Metrics"])

    _poll(names, lambda n: n == ["Backfilled", "Live"], description="both metrics listed")
    recent = names(RecentlyActive="PT3H")
    assert recent == ["Backfilled", "Live"], (
        f"both metrics were published moments ago, so both are recently active; got {recent!r}"
    )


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
