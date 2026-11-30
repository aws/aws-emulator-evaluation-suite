"""dimension-values-are-case-sensitive-so-a-recased-operation-is-a-separate-series."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "dimension-values-are-case-sensitive-so-a-recased-operation-is-a-separate-series"
GROUP = "metric-aggregation"
SERVICES = ["cloudwatch"]

# One component published under three spellings of the same Operation value.
_SPELLINGS = {"ProcessFrame": 612.0, "processframe": 7.0, "PROCESSFRAME": 95.0}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Dimension values are case-sensitive: Operation=ProcessFrame, processframe and PROCESSFRAME are
    three series, each reading back only its own sample, so a recased publisher never pollutes the alarm's series.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/cloudwatch_concepts.html#Dimension
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-flint-") + "/Flint"
    ts = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=4)
    cw.put_metric_data(Namespace=namespace, MetricData=[
        {"MetricName": "Time", "Dimensions": _dims(op), "Value": v, "Unit": "Milliseconds",
         "Timestamp": ts} for op, v in _SPELLINGS.items()
    ])

    def query(op):
        pts = cw.get_metric_statistics(
            Namespace=namespace, MetricName="Time", Dimensions=_dims(op), StartTime=ts,
            EndTime=ts + timedelta(minutes=1), Period=60,
            Statistics=["SampleCount", "Minimum", "Maximum"])["Datapoints"]
        return [(p["SampleCount"], p["Minimum"], p["Maximum"]) for p in pts]

    _poll(lambda: [query(op) for op in _SPELLINGS], lambda r: all(r),
          description="every spelling's minute readable")
    got = {op: query(op) for op in _SPELLINGS}
    want = {op: [(1.0, v, v)] for op, v in _SPELLINGS.items()}
    assert got == want, (
        f"each spelling of Operation should read back only its own sample {want!r}, got {got!r}"
    )
    other = query("Processframe")
    assert other == [], f"a fourth, never-published spelling must read no data, got {other!r}"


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
