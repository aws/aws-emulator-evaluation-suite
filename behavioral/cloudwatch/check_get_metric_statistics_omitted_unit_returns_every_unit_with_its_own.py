"""get-metric-statistics-omitted-unit-returns-every-unit-with-its-own."""
from __future__ import annotations

import random
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-statistics-omitted-unit-returns-every-unit-with-its-own"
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


def _points(datapoints: list) -> set:
    return {(d["Timestamp"].astimezone(timezone.utc), d["Unit"], d["Sum"]) for d in datapoints}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetMetricStatistics without Unit returns the data of every unit a metric was published with,
    each datapoint under its own unit; a Unit narrows to that unit's data and an unused one to none.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_GetMetricStatistics.html
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-cwunit-ns-")
    metric = "JobOutput"
    first = (datetime.now(timezone.utc) - timedelta(minutes=7)).replace(second=0, microsecond=0)
    m0, m1, m2 = (first + timedelta(minutes=i) for i in range(3))
    a, b, c = (float(v) for v in random.SystemRandom().sample(range(1, 5000), 3))
    published = [(m0, "Count", a), (m1, "Seconds", b), (m2, "Count", c)]
    cw.put_metric_data(
        Namespace=namespace,
        MetricData=[
            {"MetricName": metric, "Timestamp": ts, "Value": v, "Unit": unit}
            for ts, unit, v in published
        ],
    )

    def stats(**unit):
        return cw.get_metric_statistics(
            Namespace=namespace,
            MetricName=metric,
            StartTime=first,
            EndTime=first + timedelta(minutes=3),
            Period=60,
            Statistics=["Sum"],
            **unit,
        )["Datapoints"]

    every = _wait_for(
        ctx, stats, lambda dps: len(dps) == len(published),
        "the unit-less read returning one datapoint per published minute",
    )
    assert _points(every) == set(published), (
        f"without Unit the datapoints were {sorted(_points(every))!r}, expected {sorted(published)!r}"
    )

    # Each narrowed read is polled to its expected set, so a target still ingesting is not failed.
    want_count = {(m0, "Count", a), (m2, "Count", c)}
    counted = _wait_for(
        ctx, lambda: stats(Unit="Count"), lambda dps: _points(dps) == want_count,
        "Unit=Count returning only the two Count minutes",
    )
    assert _points(counted) == want_count, (
        f"Unit=Count returned {sorted(_points(counted))!r}; expected only the two Count minutes"
    )
    want_seconds = {(m1, "Seconds", b)}
    timed = _wait_for(
        ctx, lambda: stats(Unit="Seconds"), lambda dps: _points(dps) == want_seconds,
        "Unit=Seconds returning only the Seconds minute",
    )
    assert _points(timed) == want_seconds, (
        f"Unit=Seconds returned {sorted(_points(timed))!r}; expected only the Seconds minute"
    )
    unused = _wait_for(
        ctx, lambda: stats(Unit="Bytes"), lambda dps: dps == [],
        "Unit=Bytes, never published, returning no datapoints",
    )
    assert unused == [], f"Unit=Bytes, never published, returned {unused!r}; expected no datapoints"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
