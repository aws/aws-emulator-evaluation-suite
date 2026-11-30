"""hourly-buckets-from-a-start-time-over-15-days-old-anchor-on-the-5-minute-clock."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "hourly-buckets-from-a-start-time-over-15-days-old-anchor-on-the-5-minute-clock"
GROUP = "metric-aggregation"
SERVICES = ["cloudwatch"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """A StartTime 15-63 days old is rounded down to the 5-minute clock, not the minute, so the same
    recent CPU samples split into differently anchored Period=3600 buckets than from a recent start.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_GetMetricStatistics.html
    """
    cw = ctx.client("cloudwatch")
    ns = ctx.unique_name("sim2real-flint-") + "/Flint"
    dims = [{"Name": "Camera_name", "Value": "ALL"}, {"Name": "Operation", "Value": "CPU"}]
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    # Kept 2 h 50 min back at most so every sample is inside the recent, minute-resolution window.
    base = now - timedelta(hours=2, minutes=50)
    samples = [(base + timedelta(minutes=k), 40.0 + (k % 13)) for k in range(160)]
    for i in range(0, len(samples), 150):
        cw.put_metric_data(Namespace=ns, MetricData=[
            {"MetricName": "NonIdlePct", "Dimensions": dims, "Value": v, "Unit": "Percent",
             "Timestamp": t} for t, v in samples[i:i + 150]])

    def query(start):
        pts = cw.get_metric_statistics(Namespace=ns, MetricName="NonIdlePct", Dimensions=dims,
                                       StartTime=start, EndTime=now + timedelta(minutes=1),
                                       Period=3600, Statistics=["Sum", "SampleCount"])["Datapoints"]
        return sorted((p["Timestamp"], int(p["SampleCount"]), round(p["Sum"], 6)) for p in pts)

    def expected(anchor):
        buckets: dict[datetime, list[float]] = {}
        for t, v in samples:
            k = int((t - anchor).total_seconds() // 3600)
            buckets.setdefault(anchor + timedelta(hours=k), []).append(v)
        return sorted((lo, len(vs), round(sum(vs), 6)) for lo, vs in buckets.items())

    # A start 3 min 34 s past a 5-minute clock mark, so the two rounding rules differ by 3 minutes.
    recent_start = (base - timedelta(hours=1)).replace(minute=base.minute - base.minute % 5 + 3,
                                                       second=34)
    old_start = recent_start - timedelta(days=20)
    recent_anchor = recent_start.replace(second=0)
    old_anchor = old_start.replace(minute=old_start.minute - old_start.minute % 5, second=0)
    assert expected(recent_anchor) != expected(old_anchor + timedelta(days=20)), (
        "the two anchors must split the samples differently for this check to discriminate"
    )

    got = _poll(lambda: query(recent_start), lambda q: sum(n for _, n, _ in q) >= len(samples),
                description=f"all {len(samples)} CPU samples readable")
    assert got == expected(recent_anchor), (
        f"from a recent StartTime {recent_start.isoformat()} buckets should anchor on the minute "
        f"{recent_anchor.isoformat()}: expected {expected(recent_anchor)!r}, got {got!r}"
    )
    got_old = query(old_start)
    assert got_old == expected(old_anchor), (
        f"from a StartTime 20 days back ({old_start.isoformat()}) buckets should anchor on the "
        f"5-minute clock {old_anchor.isoformat()}: expected {expected(old_anchor)!r}, got {got_old!r}"
    )


_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


def _poll(probe, predicate, *, timeout_s=_POLL_DEADLINE_S, interval_s=5.0, description="condition"):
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
