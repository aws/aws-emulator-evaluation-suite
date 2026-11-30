"""period-60-and-300-bucket-one-backfill-consistently."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "period-60-and-300-bucket-one-backfill-consistently"
GROUP = "metric-aggregation"
SERVICES = ["cloudwatch"]

_CADENCE_S = 12   # one sample every 12 s
_MINUTES = 10


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """One backfill queried at Period=60 and Period=300 yields 10 and 2 buckets with equal totals.

    Fifty samples at a 12 s cadence must fold into ten 5-sample minute buckets or two 25-sample
    five-minute buckets that agree on SampleCount, Sum, Minimum and Maximum.
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-flint-") + "/Flint"
    dims = _dims("ProcessFrame")
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    start = now - timedelta(minutes=30 + now.minute % 5)  # a 5-minute boundary, safely in the past
    samples = [(start + timedelta(seconds=_CADENCE_S * i), 450.0 + 7.0 * i)
               for i in range(_MINUTES * 60 // _CADENCE_S)]
    assert len(samples) == 50, f"the backfill should hold 50 samples, built {len(samples)}"
    cw.put_metric_data(Namespace=namespace, MetricData=[
        {"MetricName": "Time", "Dimensions": dims, "Value": v, "Unit": "Milliseconds",
         "Timestamp": ts} for ts, v in samples
    ])
    end = start + timedelta(minutes=_MINUTES)
    stats = ["SampleCount", "Sum", "Minimum", "Maximum"]

    def query(period):
        return sorted(cw.get_metric_statistics(
            Namespace=namespace, MetricName="Time", Dimensions=dims, StartTime=start,
            EndTime=end, Period=period, Statistics=stats)["Datapoints"],
            key=lambda d: d["Timestamp"])

    fine = _poll(lambda: query(60), lambda d: sum(p["SampleCount"] for p in d) >= 50,
                 description="all 50 samples readable at Period=60")
    coarse = query(300)
    assert len(fine) == 10, f"Period=60 over 10 minutes should give 10 buckets, got {len(fine)}"
    assert [p["SampleCount"] for p in fine] == [5.0] * 10, (
        f"each minute should hold 5 samples, got {[p['SampleCount'] for p in fine]!r}"
    )
    assert len(coarse) == 2, f"Period=300 should give 2 buckets, got {coarse!r}"
    assert [p["SampleCount"] for p in coarse] == [25.0, 25.0], (
        f"each five-minute bucket should hold 25 samples, got {[p['SampleCount'] for p in coarse]!r}"
    )
    assert [p["Timestamp"] for p in coarse] == [fine[0]["Timestamp"], fine[5]["Timestamp"]], (
        f"five-minute buckets should start where minutes 0 and 5 start: "
        f"{[p['Timestamp'] for p in coarse]!r}"
    )
    for agg, fold in (("Sum", sum), ("Minimum", min), ("Maximum", max)):
        a = round(fold(p[agg] for p in fine), 6)
        b = round(fold(p[agg] for p in coarse), 6)
        want = round(fold(v for _, v in samples), 6)
        assert a == b == want, f"{agg}: Period=60 folds to {a!r}, Period=300 to {b!r}, data says {want!r}"


_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


def _dims(operation: str) -> list[dict]:
    """The two-dimension identity every Time datum is published under."""
    return [{"Name": "Camera_name", "Value": "ALL"}, {"Name": "Operation", "Value": operation}]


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
