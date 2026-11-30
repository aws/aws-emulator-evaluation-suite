"""get-service-graph-over-a-6-hour-window-rejected."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-service-graph-over-a-6-hour-window-rejected"
GROUP = "trace-query"
SERVICES = ["xray"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetServiceGraph accepts a window of exactly 6 h and rejects one a minute longer, with the
    exact InvalidRequestException message, while the 6 h call itself finds the published node."""
    xr = ctx.client("xray")
    service = ctx.unique_name("sim2real-flint-motion-")
    put = xr.put_trace_segments(TraceSegmentDocuments=[
        json.dumps(_frame(service, _trace_id(), internal_s=2.0, quartz_s=19.0))])
    assert put["UnprocessedTraceSegments"] == [], f"the segment was not accepted: {put!r}"

    def window(hours, minutes=0):
        end = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(minutes=1)
        return {"StartTime": end - timedelta(hours=hours, minutes=minutes), "EndTime": end}

    def names():
        kw, out = window(6), []
        while True:
            page = xr.get_service_graph(**kw)
            out.extend(s.get("Name") for s in page.get("Services", []) if s.get("Type") is None)
            if not page.get("NextToken"):
                return out
            kw["NextToken"] = page["NextToken"]

    got = _poll(names, lambda n: service in n, description="the frame's service in a 6 h graph")
    assert got.count(service) == 1, f"the 6 h graph should hold the service once, got {got.count(service)}"
    code, message = _error(lambda: xr.get_service_graph(**window(6, 1)))
    assert code == "InvalidRequestException", (
        f"a 6 h + 1 min service-graph window should be rejected with InvalidRequestException, got {code!r}"
    )
    assert message == "Time range cannot be longer than 6 hours", f"unexpected message: {message!r}"


_POLL_DEADLINE_S = 180.0  # a ceiling for a poll to FAIL at; never asserted as a latency


def _hex(n: int) -> str:
    return os.urandom(n).hex()


def _trace_id() -> str:
    return f"1-{int(time.time()):08x}-{_hex(12)}"


def _frame(service: str, trace_id: str, internal_s: float, quartz_s: float, *,
           remote: bool = False) -> dict:
    """The scenario's per-frame trace: a root segment, the InternalPipeline subsegment, then the
    QuartzAPI subsegment for the downstream ReportPerson call -- the shape the estate's ECS task
    publishes. `remote` adds `namespace: remote`, which the ECS task's publisher does NOT set."""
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


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a call that SUCCEEDS is the mismatch, named as such."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        return error.get("Code"), error.get("Message")
    raise AssertionError(f"the call succeeded; real AWS rejects it, got {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
