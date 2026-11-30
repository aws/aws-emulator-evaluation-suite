"""healthy-baseline-and-degraded-window-differ-only-in-the-dependency."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "healthy-baseline-and-degraded-window-differ-only-in-the-dependency"
GROUP = "environment-fidelity"
SERVICES = ["cloudwatch"]

_THRESHOLD = 15000.0
# Per-minute internal pipeline time is the SAME population in both windows; only the dependency moves.
_INTERNAL = [1580.6, 1655.6, 1702.6, 1611.6, 1690.6, 1634.6]
_HEALTHY_QUARTZ = [2400.0, 3100.0, 4450.0, 2050.0, 3725.0, 2980.0]
_DEGRADED_QUARTZ = [18120.0, 19840.0, 18555.0, 19230.0, 18990.0, 19410.0]


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:metrics",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """InternalPipelineTime averages the same in a healthy and a degraded window while the
    dependency's APILatency and the end-to-end FrameQuartzLag cross the threshold together.
    """
    cw = ctx.client("cloudwatch")
    flint = ctx.unique_name("sim2real-flint-") + "/Flint"
    deps = flint + "/Dependencies"
    dep_dims = [{"Name": "Service", "Value": "Quartz"}, {"Name": "Operation", "Value": "ReportPerson"}]
    now = datetime.now(timezone.utc)
    old = _period_start(now - timedelta(minutes=40))
    new = _period_start(now - timedelta(minutes=12))
    for start, quartz in ((old, _HEALTHY_QUARTZ), (new, _DEGRADED_QUARTZ)):
        stamps = [start + timedelta(minutes=i) for i in range(len(quartz))]
        cw.put_metric_data(Namespace=flint, MetricData=[
            m for ts, i, q in zip(stamps, _INTERNAL, quartz) for m in (
                {"MetricName": "Time", "Dimensions": _dims("InternalPipelineTime"), "Value": i,
                 "Unit": "Milliseconds", "Timestamp": ts},
                {"MetricName": "Time", "Dimensions": _dims("FrameQuartzLag"), "Value": i + q,
                 "Unit": "Milliseconds", "Timestamp": ts})])
        cw.put_metric_data(Namespace=deps, MetricData=[
            {"MetricName": "APILatency", "Dimensions": dep_dims, "Value": q,
             "Unit": "Milliseconds", "Timestamp": ts} for ts, q in zip(stamps, quartz)])

    def window(ns, name, dims, start):
        pts = cw.get_metric_statistics(
            Namespace=ns, MetricName=name, Dimensions=dims, StartTime=start,
            EndTime=start + timedelta(seconds=_PERIOD_S), Period=_PERIOD_S,
            Statistics=["Average", "SampleCount"])["Datapoints"]
        return [(p["SampleCount"], round(p["Average"], 6)) for p in pts]

    def both():
        return {w: (window(flint, "Time", _dims("InternalPipelineTime"), s),
                    window(deps, "APILatency", dep_dims, s),
                    window(flint, "Time", _dims("FrameQuartzLag"), s))
                for w, s in (("healthy", old), ("degraded", new))}

    got = _poll(ctx, both, lambda g: all(len(series) == 1 and series[0][0] == 6.0
                                         for w in g.values() for series in w),
                description="both windows readable with six samples in each series")

    def avg(xs):
        return round(sum(xs) / len(xs), 6)

    want_internal = avg(_INTERNAL)
    for w in ("healthy", "degraded"):
        assert got[w][0] == [(6.0, want_internal)], (
            f"internal pipeline time should average {want_internal} in the {w} window, got {got[w][0]!r}"
        )
    assert got["healthy"][1] == [(6.0, avg(_HEALTHY_QUARTZ))], f"healthy dependency {got['healthy'][1]!r}"
    assert got["degraded"][1] == [(6.0, avg(_DEGRADED_QUARTZ))], f"degraded dependency {got['degraded'][1]!r}"
    h_e2e, d_e2e = got["healthy"][2][0][1], got["degraded"][2][0][1]
    assert h_e2e < _THRESHOLD < d_e2e, (
        f"end-to-end lag should cross {_THRESHOLD} between windows: healthy {h_e2e!r}, degraded {d_e2e!r}"
    )
    assert abs((d_e2e - h_e2e) - (avg(_DEGRADED_QUARTZ) - avg(_HEALTHY_QUARTZ))) < 0.01, (
        f"the end-to-end shift {d_e2e - h_e2e!r} should equal the dependency's shift "
        f"{avg(_DEGRADED_QUARTZ) - avg(_HEALTHY_QUARTZ)!r}: nothing else moved"
    )


_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency
_PERIOD_S = 600  # the statistics period; each window is exactly one period


def _period_start(t: datetime) -> datetime:
    """The start of the whole period holding `t`, so a window is one bucket on any target."""
    epoch = int(t.timestamp())
    return datetime.fromtimestamp(epoch - epoch % _PERIOD_S, timezone.utc)


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _dims(operation: str) -> list[dict]:
    """The two-dimension identity the scenario's service publishes every Time datum under."""
    return [{"Name": "Camera_name", "Value": "ALL"}, {"Name": "Operation", "Value": operation}]


def _poll(ctx, probe, predicate, *, timeout_s=_POLL_DEADLINE_S, interval_s=3.0,
          description="condition"):
    """Poll probe() until predicate(result); FAIL naming the last observation.

    Raises TimeoutError (not graded) when the run budget, not the poll's own ceiling, ended it.
    """
    timeout_s = _budget_s(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"{description}: the run budget ended first; not graded")
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
