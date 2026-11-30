"""backfill-replayed-with-reordered-dimensions-merges-into-one-series."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "backfill-replayed-with-reordered-dimensions-merges-into-one-series"
GROUP = "data-plane"
SERVICES = ["cloudwatch"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A datum written with its dimensions in the opposite order lands in the SAME series: the
    dimension set is unordered on write, so both orders read back SampleCount 2 and the summed value.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/cloudwatch_concepts.html#Dimension
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-flint-") + "/Flint"
    camera = {"Name": "Camera_name", "Value": "ALL"}
    operation = {"Name": "Operation", "Value": "FrameQuartzLag"}
    ts = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=40)

    def put(dims, value):
        cw.put_metric_data(Namespace=namespace, MetricData=[{
            "MetricName": "Time", "Dimensions": dims, "Value": value, "Unit": "Milliseconds",
            "Timestamp": ts}])

    def read(dims):
        pts = cw.get_metric_statistics(
            Namespace=namespace, MetricName="Time", Dimensions=dims, StartTime=ts,
            EndTime=ts + timedelta(minutes=1), Period=60,
            Statistics=["SampleCount", "Sum", "Minimum", "Maximum"])["Datapoints"]
        return [(p["SampleCount"], p["Sum"], p["Minimum"], p["Maximum"]) for p in pts]

    put([camera, operation], 4321.0)
    first = _poll(lambda: read([camera, operation]), lambda r: r != [],
                  description="the first datum is readable")
    assert first == [(1.0, 4321.0, 4321.0, 4321.0)], (
        f"after one write the minute should read [(1, 4321, 4321, 4321)], got {first!r}"
    )

    put([operation, camera], 1000.0)
    merged = (2.0, 5321.0, 1000.0, 4321.0)
    got = _poll(lambda: read([camera, operation]), lambda r: r != first,
                description="the reordered replay is readable under the original order")
    assert got == [merged], (
        f"the replay with dimensions reversed should merge into the same series as "
        f"[(2, 5321, 1000, 4321)], got {got!r}"
    )
    reversed_read = read([operation, camera])
    assert reversed_read == [merged], (
        f"reading with the dimensions reversed should return the same merged minute "
        f"[(2, 5321, 1000, 4321)], got {reversed_read!r}"
    )


_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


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
