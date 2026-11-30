"""trace-summary-users-names-the-root-segment-user-and-a-user-filter-selects-it."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "trace-summary-users-names-the-root-segment-user-and-a-user-filter-selects-it"
GROUP = "trace-data"
SERVICES = ["xray"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The `user` a segment records surfaces in its trace summary's Users, and a `user = "..."` filter
    selects exactly that trace, not a twin frame of the same service that carries no user.

    Reference: https://docs.aws.amazon.com/xray/latest/devguide/xray-console-filters.html
    """
    xr = ctx.client("xray")
    service = ctx.unique_name("sim2real-flint-motion-")
    user = ctx.unique_name("camera-")
    tagged, anonymous = _trace_id(), _trace_id()
    put = xr.put_trace_segments(TraceSegmentDocuments=[
        json.dumps(_frame(service, tagged, user=user)), json.dumps(_frame(service, anonymous))])
    assert put["UnprocessedTraceSegments"] == [], f"segments were not accepted: {put!r}"

    every = _poll(lambda: {s["Id"]: s for s in _summaries(xr, f'service("{service}")')},
                  lambda by_id: {tagged, anonymous} <= set(by_id),
                  description="both frames summarised for the minted service")
    names = [u["UserName"] for u in every[tagged]["Users"]]
    assert names == [user], (
        f"the summary of the frame recorded for user {user!r} lists Users {every[tagged]['Users']!r}"
    )
    assert not every[anonymous].get("Users", []), (
        f"the frame recorded with no user lists Users {every[anonymous]['Users']!r}"
    )
    selected = sorted(s["Id"] for s in _summaries(xr, f'service("{service}") AND user = "{user}"'))
    assert selected == [tagged], (
        f'user = "{user}" must select exactly the frame that recorded it ({tagged}), selected '
        f"{selected!r}"
    )


def _frame(service: str, trace_id: str, *, user: str | None = None) -> dict:
    """The scenario's per-frame root segment with its downstream QuartzAPI subsegment."""
    start = time.time() - 10.0
    doc = {
        "name": service, "id": _hex(8), "trace_id": trace_id, "start_time": start,
        "end_time": start + 4.0,
        "subsegments": [{"name": "QuartzAPI", "id": _hex(8), "start_time": start + 1.0,
                         "end_time": start + 4.0}],
    }
    if user is not None:
        doc["user"] = user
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
