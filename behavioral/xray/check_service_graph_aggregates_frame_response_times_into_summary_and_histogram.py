"""service-graph-aggregates-frame-response-times-into-summary-and-histogram."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "service-graph-aggregates-frame-response-times-into-summary-and-histogram"
GROUP = "trace-topology"
SERVICES = ["xray"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Three frames of one service (21, 17 and 5 s) surface in GetServiceGraph as ONE node whose
    SummaryStatistics count three OK requests totalling 43 s and whose ResponseTimeHistogram holds
    one request at each of 21, 17 and 5 s: the service map aggregates, it does not echo one frame."""
    xr = ctx.client("xray")
    service = ctx.unique_name("sim2real-flint-motion-")
    frames = [(2.0, 19.0), (14.0, 3.0), (1.6, 3.4)]
    put = xr.put_trace_segments(TraceSegmentDocuments=[
        json.dumps(_frame(service, _trace_id(), internal_s=i, quartz_s=q)) for i, q in frames])
    assert put["UnprocessedTraceSegments"] == [], f"segments were not accepted: {put!r}"

    def node():
        now = datetime.now(timezone.utc)
        kw = {"StartTime": now - timedelta(minutes=15), "EndTime": now + timedelta(minutes=1)}
        found = []
        while True:
            page = xr.get_service_graph(**kw)
            found.extend(s for s in page.get("Services", [])
                         if s.get("Name") == service and s.get("Type") is None)
            if not page.get("NextToken"):
                return found
            kw["NextToken"] = page["NextToken"]

    got = _poll(node, lambda n: len(n) == 1 and n[0]["SummaryStatistics"].get("TotalCount") == 3,
                description="the frame service's node aggregating all three frames")
    stats = got[0]["SummaryStatistics"]
    assert (stats["TotalCount"], stats["OkCount"]) == (3, 3), (
        f"the node should count three OK requests, it reads {stats!r}"
    )
    assert abs(stats["TotalResponseTime"] - 43.0) < 0.01, (
        f"the node's TotalResponseTime should be 21 + 17 + 5 = 43 s, got {stats['TotalResponseTime']!r}"
    )
    hist = sorted((round(h["Value"], 2), h["Count"]) for h in got[0]["ResponseTimeHistogram"])
    assert hist == [(5.0, 1), (17.0, 1), (21.0, 1)], (
        f"the response-time histogram should hold one request at each of 5, 17 and 21 s, got {hist!r}"
    )


_POLL_DEADLINE_S = 180.0  # a ceiling for a poll to FAIL at; never asserted as a latency


def _hex(n: int) -> str:
    return os.urandom(n).hex()


def _trace_id() -> str:
    return f"1-{int(time.time()):08x}-{_hex(12)}"


def _frame(service: str, trace_id: str, internal_s: float, quartz_s: float, *,
           remote: bool = False) -> dict:
    """The scenario's per-frame trace: a root segment, the InternalPipeline subsegment, then the
    QuartzAPI subsegment for the downstream ReportPerson call -- the shape the estate's ECS task
    publishes. `remote` adds `namespace: remote`, which the scenario's publisher does NOT set."""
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
