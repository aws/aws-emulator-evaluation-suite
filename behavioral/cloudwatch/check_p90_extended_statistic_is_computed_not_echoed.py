"""p90-extended-statistic-is-computed-not-echoed."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "p90-extended-statistic-is-computed-not-echoed"
GROUP = "metric-aggregation"
SERVICES = ["cloudwatch"]

# Ten frame-to-dependency latencies inside each of two adjacent, non-overlapping one-minute
# periods. Distinct on purpose, and the two periods' ranges do not overlap: a percentile that
# blends or echoes across periods instead of computing each period's own cannot land in both
# periods' bands at once.
_VALUES_A = [1000.0 * i for i in range(1, 11)]
_VALUES_B = [50000.0 + 1000.0 * i for i in range(1, 11)]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Two adjacent one-minute periods each compute their own p90 and p50 from only their own
    ten samples, in a band near their own top decile and median -- not blended across periods or
    echoed from one shared maximum or mean.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/cloudwatch_concepts.html
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-flint-") + "/Flint"
    dims = _dims("FrameQuartzLag")
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    minute_a = now - timedelta(minutes=10)
    minute_b = minute_a + timedelta(minutes=1)

    def put(minute, values):
        cw.put_metric_data(Namespace=namespace, MetricData=[
            {"MetricName": "Time", "Dimensions": dims, "Value": v, "Unit": "Milliseconds",
             "Timestamp": minute + timedelta(seconds=5 * i)} for i, v in enumerate(values)
        ])

    put(minute_a, _VALUES_A)
    put(minute_b, _VALUES_B)

    def query():
        return sorted(cw.get_metric_statistics(
            Namespace=namespace, MetricName="Time", Dimensions=dims, StartTime=minute_a,
            EndTime=minute_b + timedelta(seconds=60), Period=60,
            ExtendedStatistics=["p90", "p50", "p100"])["Datapoints"], key=lambda d: d["Timestamp"])

    pts = _poll(query, lambda d: len(d) >= 2, description="both published minutes are readable")
    assert len(pts) == 2, f"two one-minute periods of samples should be two datapoints, got {pts!r}"
    ext_a, ext_b = pts[0]["ExtendedStatistics"], pts[1]["ExtendedStatistics"]

    assert ext_a["p100"] == max(_VALUES_A), (
        f"period A's p100 should equal its own maximum {max(_VALUES_A)}, got {ext_a!r}"
    )
    assert ext_b["p100"] == max(_VALUES_B), (
        f"period B's p100 should equal its own maximum {max(_VALUES_B)}, got {ext_b!r}"
    )
    assert _VALUES_A[8] <= ext_a["p90"] <= _VALUES_A[9], (
        f"period A's p90 of {_VALUES_A!r} should fall between its 9th and 10th sample, got {ext_a['p90']!r}"
    )
    assert _VALUES_B[8] <= ext_b["p90"] <= _VALUES_B[9], (
        f"period B's p90 of {_VALUES_B!r} should fall between its 9th and 10th sample, got {ext_b['p90']!r}"
    )
    assert _VALUES_A[4] <= ext_a["p50"] <= _VALUES_A[5], (
        f"period A's p50 of {_VALUES_A!r} should fall between its 5th and 6th sample, got {ext_a['p50']!r}"
    )
    assert _VALUES_B[4] <= ext_b["p50"] <= _VALUES_B[5], (
        f"period B's p50 of {_VALUES_B!r} should fall between its 5th and 6th sample, got {ext_b['p50']!r}"
    )
    assert ext_a["p50"] < ext_a["p90"] < ext_a["p100"], f"period A's percentiles are not ordered: {ext_a!r}"
    assert ext_b["p50"] < ext_b["p90"] < ext_b["p100"], f"period B's percentiles are not ordered: {ext_b!r}"
    assert ext_b["p90"] > ext_a["p100"], (
        f"period B's p90 ({ext_b['p90']!r}) should exceed period A's p100 ({ext_a['p100']!r}): the "
        f"two periods' values do not overlap, so an evaluator that blends samples across periods, "
        f"or echoes one shared percentile into both, cannot land here"
    )


_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


def _dims(operation: str) -> list[dict]:
    """The two-dimension identity the scenario's service publishes every Time datum under."""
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
