"""trace-summary-http-comes-from-the-root-segment-not-the-downstream-subsegment."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "trace-summary-http-comes-from-the-root-segment-not-the-downstream-subsegment"
GROUP = "trace-data"
SERVICES = ["xray"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A trace summary's Http block describes the request the trace served, taken from the root
    segment's http block, not from the downstream call recorded in its QuartzAPI subsegment.

    Reference: https://docs.aws.amazon.com/xray/latest/api/API_TraceSummary.html
    """
    xr = ctx.client("xray")
    service = ctx.unique_name("sim2real-flint-motion-")
    tid = _trace_id()
    root_url = f"https://flint.example/{service}/frames"
    start = time.time() - 26.0
    doc = {
        "name": service, "id": _hex(8), "trace_id": tid, "start_time": start, "end_time": start + 21.0,
        "http": {"request": {"method": "GET", "url": root_url, "user_agent": "flint-camera/2.1",
                             "client_ip": "198.51.100.23"},
                 "response": {"status": 202}},
        "subsegments": [
            {"name": "InternalPipeline", "id": _hex(8), "start_time": start, "end_time": start + 2.0},
            {"name": "QuartzAPI", "id": _hex(8), "start_time": start + 2.0, "end_time": start + 21.0,
             "http": {"request": {"method": "POST", "url": "https://quartz.example/v1/report-person"},
                      "response": {"status": 200}}},
        ],
    }
    put = xr.put_trace_segments(TraceSegmentDocuments=[json.dumps(doc)])
    assert put["UnprocessedTraceSegments"] == [], f"the segment was not accepted: {put!r}"

    found = _poll(lambda: [s for s in _summaries(xr, f'service("{service}")') if s["Id"] == tid],
                  lambda s: len(s) == 1, description=f"trace {tid} summarised for the minted service")
    http = found[0]["Http"]
    assert http == {"HttpURL": root_url, "HttpStatus": 202, "HttpMethod": "GET",
                    "UserAgent": "flint-camera/2.1", "ClientIp": "198.51.100.23"}, (
        f"the summary's Http reads {http!r}; it must describe the root segment's GET {root_url} "
        f"answered 202, not the QuartzAPI subsegment's POST answered 200"
    )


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
