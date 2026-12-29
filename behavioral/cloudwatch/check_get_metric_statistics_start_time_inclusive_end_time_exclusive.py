"""get-metric-statistics-start-time-inclusive-end-time-exclusive."""
from __future__ import annotations

import random
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-statistics-start-time-inclusive-end-time-exclusive"
GROUP = "metric-statistics"
SERVICES = ["cloudwatch"]


def _wait_for(ctx, read, ready, what: str, cap_s: float = 150.0):
    """Read until ``ready(answer)``; raise naming ``what`` and the last answer when time runs out."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    deadline = time.monotonic() + cap
    answer = read()
    while not ready(answer):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {cap:.0f}s; last answer {answer!r}")
        time.sleep(2.0)
        answer = read()
    return answer


def _by_stamp(datapoints: list) -> dict:
    return {d["Timestamp"].astimezone(timezone.utc): (d["Sum"], d["SampleCount"]) for d in datapoints}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetMetricStatistics includes a datum stamped exactly at StartTime and excludes one stamped
    exactly at EndTime, and one a second before StartTime stays out of the first period.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_GetMetricStatistics.html
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-cwedge-ns-")
    metric = "Orders"
    start = (datetime.now(timezone.utc) - timedelta(minutes=8)).replace(second=0, microsecond=0)
    end = start + timedelta(minutes=2)
    before, at_start, last_second, at_end = (
        float(v) for v in random.SystemRandom().sample(range(1, 4000), 4)
    )
    cw.put_metric_data(
        Namespace=namespace,
        MetricData=[
            {"MetricName": metric, "Timestamp": ts, "Value": v, "Unit": "Count"}
            for ts, v in (
                (start - timedelta(seconds=1), before),
                (start, at_start),
                (end - timedelta(seconds=1), last_second),
                (end, at_end),
            )
        ],
    )

    def stats(lo, hi, period=60):
        return cw.get_metric_statistics(
            Namespace=namespace, MetricName=metric, StartTime=lo, EndTime=hi,
            Period=period, Statistics=["Sum", "SampleCount"],
        )["Datapoints"]

    # The wide read waits until all four data have landed, so the edge reads see the final series.
    wide = _wait_for(
        ctx, lambda: stats(start - timedelta(minutes=1), end + timedelta(minutes=1)),
        lambda dps: sum(d["SampleCount"] for d in dps) == 4,
        "all four published data visible in the wide window",
    )
    assert _by_stamp(wide) == {
        start - timedelta(minutes=1): (before, 1.0),
        start: (at_start, 1.0),
        start + timedelta(minutes=1): (last_second, 1.0),
        end: (at_end, 1.0),
    }, f"the wide window returned {_by_stamp(wide)!r}"

    # Each edge read is polled to its expected buckets, so a target still ingesting is not failed.
    want_edge = {start: (at_start, 1.0), start + timedelta(minutes=1): (last_second, 1.0)}
    edge = _by_stamp(_wait_for(
        ctx, lambda: stats(start, end), lambda dps: _by_stamp(dps) == want_edge,
        "[StartTime, EndTime) by minute returning the two in-window minutes",
    ))
    assert edge == want_edge, (
        f"[StartTime, EndTime) by minute returned {edge!r}; expected the datum at StartTime and "
        f"the one a second before EndTime, without the data before StartTime or at EndTime"
    )

    want_whole = {start: (at_start + last_second, 2.0)}
    whole = _by_stamp(_wait_for(
        ctx, lambda: stats(start, end, period=120), lambda dps: _by_stamp(dps) == want_whole,
        "[StartTime, EndTime) as one period returning the two in-window data",
    ))
    assert whole == want_whole, (
        f"[StartTime, EndTime) as one period returned {whole!r}; expected "
        f"Sum {at_start + last_second!r} over 2 samples"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
