"""rootcause-entity-filter-separates-dependency-bound-from-pipeline-bound-frames."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "rootcause-entity-filter-separates-dependency-bound-from-pipeline-bound-frames"
GROUP = "trace-data"
SERVICES = ["xray"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Two frames both over 15 s, one losing its time to QuartzAPI and one to InternalPipeline,
    both pass `responsetime > 15`, but `rootcause.responsetime.entity { name = ... }` returns
    exactly the matching frame for each subsegment name.
    """
    xr = ctx.client("xray")
    service = ctx.unique_name("sim2real-flint-motion-")
    dep_bound, pipe_bound = _trace_id(), _trace_id()
    put = xr.put_trace_segments(TraceSegmentDocuments=[
        json.dumps(_frame(service, dep_bound, internal_s=2.0, quartz_s=19.0)),
        json.dumps(_frame(service, pipe_bound, internal_s=14.0, quartz_s=3.0))])
    assert put["UnprocessedTraceSegments"] == [], f"segments were not accepted: {put!r}"

    scope = f'service("{service}")'
    every = _poll(lambda: _summaries(xr, scope), lambda s: len({t["Id"] for t in s}) >= 2,
                  description="both frames indexed for the minted service")
    assert sorted({t["Id"] for t in every}) == sorted([dep_bound, pipe_bound]), (
        f"the service filter should index exactly the two frames, got {sorted(t['Id'] for t in every)!r}"
    )
    slow = sorted(t["Id"] for t in _summaries(xr, f"{scope} AND responsetime > 15"))
    assert slow == sorted([dep_bound, pipe_bound]), (
        f"both frames exceed 15 s, so responsetime > 15 should keep both, got {slow!r}"
    )
    quartz = [t["Id"] for t in _summaries(
        xr, f'{scope} AND rootcause.responsetime.entity {{ name = "QuartzAPI" }}')]
    assert quartz == [dep_bound], (
        f"the QuartzAPI root-cause filter should keep only the dependency-bound frame "
        f"{dep_bound!r}, got {quartz!r}"
    )
    pipeline = [t["Id"] for t in _summaries(
        xr, f'{scope} AND rootcause.responsetime.entity {{ name = "InternalPipeline" }}')]
    assert pipeline == [pipe_bound], (
        f"the InternalPipeline root-cause filter should keep only the pipeline-bound frame "
        f"{pipe_bound!r}, got {pipeline!r}"
    )


_POLL_DEADLINE_S = 180.0  # a ceiling for a poll to FAIL at; never asserted as a latency


def _hex(n: int) -> str:
    return os.urandom(n).hex()


def _trace_id() -> str:
    return f"1-{int(time.time()):08x}-{_hex(12)}"


def _frame(service: str, trace_id: str, internal_s: float, quartz_s: float, *,
           remote: bool = False) -> dict:
    """A root segment with an InternalPipeline subsegment then a QuartzAPI subsegment for the
    downstream call; `remote` adds `namespace: remote` to the QuartzAPI subsegment."""
    start = time.time() - (internal_s + quartz_s) - 5.0
    quartz = {"name": "QuartzAPI", "id": _hex(8), "start_time": start + internal_s,
              "end_time": start + internal_s + quartz_s,
              "http": {"request": {"method": "POST", "url": "https://quartz-api.example/v1/report-person"},
                       "response": {"status": 200}},
              "metadata": {"service": "Quartz", "operation": "ReportPerson"}}
    if remote:
        quartz["namespace"] = "remote"
    return {
        "name": service, "id": _hex(8), "trace_id": trace_id,
        "start_time": start, "end_time": start + internal_s + quartz_s,
        "subsegments": [
            {"name": "InternalPipeline", "id": _hex(8), "start_time": start,
             "end_time": start + internal_s,
             "metadata": {"operations": {"MotionDetection": "1.6ms"}}},
            quartz,
        ],
    }


def _summaries(xr, expr: str) -> list[dict]:
    """Every summary matching expr over the last 15 minutes, all pages."""
    now = datetime.now(timezone.utc)
    kw = {"StartTime": now - timedelta(minutes=15), "EndTime": now + timedelta(minutes=1),
          "FilterExpression": expr}
    out = []
    while True:
        page = xr.get_trace_summaries(**kw)
        out.extend(page.get("TraceSummaries", []))
        if not page.get("NextToken"):
            return out
        kw["NextToken"] = page["NextToken"]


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


def _error_code(fn) -> str:
    """The error code fn() raises; a call that SUCCEEDS is the mismatch, named as such."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
