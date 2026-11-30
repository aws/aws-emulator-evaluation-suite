"""error-root-cause-names-the-downstream-subsegment-that-raised."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "error-root-cause-names-the-downstream-subsegment-that-raised"
GROUP = "trace-data"
SERVICES = ["xray"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """When the downstream QuartzAPI call of a frame fails with a 4xx and an exception, the trace
    summary's ErrorRootCauses ends at that subsegment and names its exception; a healthy twin has none.

    Reference: https://docs.aws.amazon.com/xray/latest/api/API_ErrorRootCause.html
    """
    xr = ctx.client("xray")
    service = ctx.unique_name("sim2real-flint-motion-")
    failed, healthy = _trace_id(), _trace_id()
    exc_type = f"QuartzRejected{_hex(4)}"
    put = xr.put_trace_segments(TraceSegmentDocuments=[
        json.dumps(_frame(service, failed, exc_type=exc_type)), json.dumps(_frame(service, healthy))])
    assert put["UnprocessedTraceSegments"] == [], f"segments were not accepted: {put!r}"

    every = _poll(lambda: {s["Id"]: s for s in _summaries(xr, f'service("{service}")')},
                  lambda by_id: {failed, healthy} <= set(by_id)
                  and bool(by_id[failed].get("ErrorRootCauses")),
                  description="both frames summarised and an error root cause derived for the failed one")
    bad, good = every[failed], every[healthy]
    assert (bad["HasError"], bad["HasFault"]) == (True, False), (
        f"the failed frame summarises HasError={bad['HasError']!r} HasFault={bad['HasFault']!r}"
    )
    services = bad["ErrorRootCauses"][0]["Services"]
    path = services[0]["EntityPath"]
    assert path[-1]["Name"] == "QuartzAPI", (
        f"the error root cause must end at the QuartzAPI subsegment that raised, path is {path!r}"
    )
    raised = [(e["Name"], e["Message"]) for e in path[-1]["Exceptions"]]
    assert raised == [(exc_type, "ReportPerson rejected the frame")], (
        f"the root-cause entity must name the subsegment's exception, got {raised!r}"
    )
    assert (good["HasError"], good.get("ErrorRootCauses", [])) == (False, []), (
        f"the healthy twin summarises HasError={good['HasError']!r} "
        f"ErrorRootCauses={good.get('ErrorRootCauses')!r}"
    )


def _frame(service: str, trace_id: str, *, exc_type: str | None = None) -> dict:
    """The per-frame root segment; with exc_type its QuartzAPI call fails 400 with that exception."""
    start = time.time() - 10.0
    quartz = {"name": "QuartzAPI", "id": _hex(8), "start_time": start + 1.0, "end_time": start + 4.0,
              "http": {"request": {"method": "POST", "url": "https://quartz.example/v1/report-person"},
                       "response": {"status": 400 if exc_type else 200}}}
    doc = {"name": service, "id": _hex(8), "trace_id": trace_id, "start_time": start,
           "end_time": start + 4.0, "subsegments": [quartz]}
    if exc_type:
        quartz["error"] = True
        quartz["cause"] = {"working_directory": "/app", "exceptions": [
            {"id": _hex(8), "type": exc_type, "message": "ReportPerson rejected the frame"}]}
        doc["error"] = True
    return doc


_POLL_DEADLINE_S = 180.0  # a ceiling for a poll to FAIL at; never asserted as a latency


def _hex(n: int) -> str:
    return os.urandom(n).hex()


def _trace_id() -> str:
    return f"1-{int(time.time()):08x}-{_hex(12)}"


def _summaries(xr, expr: str) -> list[dict]:
    """Every summary matching expr over the last 15 minutes, all pages."""
    now = datetime.now(timezone.utc)
    kw = {"StartTime": now - timedelta(minutes=15), "EndTime": now + timedelta(minutes=1),
          "FilterExpression": expr}
    out = []
    while True:
        page = xr.get_trace_summaries(**kw)
        out.extend(page["TraceSummaries"])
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
