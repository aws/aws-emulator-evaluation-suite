"""duration-filter-keeps-an-async-tail-trace-that-responsetime-excludes."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "duration-filter-keeps-an-async-tail-trace-that-responsetime-excludes"
GROUP = "trace-data"
SERVICES = ["xray"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`duration` spans the whole trace and `responsetime` only the root segment: a synchronous 21 s
    trace and an async one (root 5 s, child segment to 20 s) report (21, 21) and (20, 5), so
    `duration > 15` keeps both and `responsetime > 15` keeps only the synchronous one.
    """
    xr = ctx.client("xray")
    service = ctx.unique_name("sim2real-flint-motion-")
    frame, tail = _trace_id(), _trace_id()
    start = time.time() - 30.0
    root = {"name": service, "id": _hex(8), "trace_id": tail, "start_time": start,
            "end_time": start + 5.0}
    worker = {"name": f"{service}-worker", "id": _hex(8), "trace_id": tail,
              "parent_id": root["id"], "start_time": start + 1.0, "end_time": start + 20.0}
    put = xr.put_trace_segments(TraceSegmentDocuments=[
        json.dumps(_frame(service, frame, internal_s=2.0, quartz_s=19.0)),
        json.dumps(root), json.dumps(worker)])
    assert put["UnprocessedTraceSegments"] == [], f"segments were not accepted: {put!r}"

    scope = f'service("{service}")'
    every = _poll(lambda: {t["Id"]: t for t in _summaries(xr, scope)},
                  lambda s: frame in s and tail in s and s[tail]["Duration"] >= 20.0 - 0.01,
                  description="both traces indexed, the async one with its child segment merged")
    got = {k: (round(every[k]["Duration"], 2), round(every[k]["ResponseTime"], 2)) for k in (frame, tail)}
    assert got == {frame: (21.0, 21.0), tail: (20.0, 5.0)}, (
        f"(Duration, ResponseTime) should be frame=(21, 21) and async=(20, 5), got {got!r}"
    )
    by_duration = sorted(t["Id"] for t in _summaries(xr, f"{scope} AND duration > 15"))
    assert by_duration == sorted([frame, tail]), (
        f"duration > 15 should keep both traces, got {by_duration!r}"
    )
    by_response = [t["Id"] for t in _summaries(xr, f"{scope} AND responsetime > 15")]
    assert by_response == [frame], (
        f"responsetime > 15 should keep only the synchronous frame {frame!r}, got {by_response!r}"
    )


_POLL_DEADLINE_S = 180.0  # a ceiling for a poll to FAIL at; never asserted as a latency


def _hex(n: int) -> str:
    return os.urandom(n).hex()


def _trace_id() -> str:
    return f"1-{int(time.time()):08x}-{_hex(12)}"


def _frame(service: str, trace_id: str, internal_s: float, quartz_s: float, *,
           remote: bool = False) -> dict:
    """A root segment with an InternalPipeline subsegment then a downstream QuartzAPI subsegment.

    `remote` adds `namespace: remote` to the QuartzAPI subsegment.
    """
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
