"""get-metric-data-sub-minute-period-rounds-start-down-to-its-second-division."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-sub-minute-period-rounds-start-down-to-its-second-division"
GROUP = "metric-data"
SERVICES = ["cloudwatch"]

# Second offsets within one minute and their values; each value is a distinct power of two,
# so every bucket sum names exactly which points it holds.
_POINTS = {1: 1.0, 6: 2.0, 12: 4.0, 17: 8.0, 23: 16.0, 28: 32.0, 33: 64.0, 44: 128.0}


def _cap(ctx, wanted_s):
    """A poll deadline: wanted_s, kept inside the runner's remaining time."""
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 10.0))


def _series(cw, namespace, metric, period, start, end):
    resp = cw.get_metric_data(
        MetricDataQueries=[{"Id": "hr", "MetricStat": {
            "Metric": {"Namespace": namespace, "MetricName": metric},
            "Period": period, "Stat": "Sum"}}],
        StartTime=start, EndTime=end, ScanBy="TimestampAscending",
    )
    (result,) = resp["MetricDataResults"]
    return [(t.astimezone(timezone.utc), v) for t, v in zip(result["Timestamps"], result["Values"])]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """With Period 5, 10, 20 or 30, GetMetricData rounds an unaligned StartTime down to that
    second division of the minute, so the first bucket holds points written before StartTime.
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-cw-subminute/")
    metric = "Pulse"
    # A whole minute safely in the past, inside the three hours sub-minute data is kept.
    minute = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=3)

    def at(second):
        return minute + timedelta(seconds=second)

    cw.put_metric_data(Namespace=namespace, MetricData=[
        {"MetricName": metric, "Timestamp": at(s), "Value": v, "StorageResolution": 1}
        for s, v in _POINTS.items()
    ])

    deadline = time.monotonic() + _cap(ctx, 180.0)
    per_second = []
    while True:
        per_second = _series(cw, namespace, metric, 1, minute, at(60))
        if per_second == [(at(s), v) for s, v in _POINTS.items()]:
            break
        assert time.monotonic() < deadline, (
            f"the eight high-resolution points never became readable at Period=1; last read {per_second!r}"
        )
        time.sleep(2.0)

    # Each case starts between division boundaries; the expected buckets start at the boundary below.
    cases = [
        (5, at(13), at(35), [(at(10), 4.0), (at(15), 8.0), (at(20), 16.0), (at(25), 32.0), (at(30), 64.0)]),
        (10, at(7), at(40), [(at(0), 3.0), (at(10), 12.0), (at(20), 48.0), (at(30), 64.0)]),
        (20, at(27), at(60), [(at(20), 112.0), (at(40), 128.0)]),
        (30, at(44), at(60), [(at(30), 192.0)]),
    ]
    for period, start, end, want in cases:
        got = _series(cw, namespace, metric, period, start, end)
        assert got == want, (
            f"Period={period} from second {start.second}: expected buckets "
            f"{[(t.isoformat(), v) for t, v in want]!r}, got {[(t.isoformat(), v) for t, v in got]!r}"
        )

    # Starting on the boundary itself gives the same buckets, so the rounding is to the division.
    aligned = _series(cw, namespace, metric, 10, at(0), at(40))
    assert aligned == cases[1][3], (
        f"Period=10 from second 0 should match the rounded read, got "
        f"{[(t.isoformat(), v) for t, v in aligned]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
