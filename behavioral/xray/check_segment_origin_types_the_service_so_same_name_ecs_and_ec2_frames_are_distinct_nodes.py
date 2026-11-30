"""segment-origin-types-the-service-so-same-name-ecs-and-ec2-frames-are-distinct-nodes."""

from __future__ import annotations

import json
import os
import time
from datetime import UTC, datetime, timedelta

from behavioral_harness import tags

CHECK = "segment-origin-types-the-service-so-same-name-ecs-and-ec2-frames-are-distinct-nodes"
GROUP = "trace-data"
SERVICES = ["xray"]

_ECS = "AWS::ECS::Container"
_EC2 = "AWS::EC2::Instance"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A segment's `origin` becomes its service's type, so same-name frames split by origin.

    Each origin is its own typed root node, and an `id(name, type)` filter selects only its frame.

    Reference: https://docs.aws.amazon.com/xray/latest/devguide/xray-console-filters.html
    """
    xr = ctx.client("xray")
    service = ctx.unique_name("sim2real-flint-motion-")
    ecs_tid, ec2_tid = _trace_id(), _trace_id()
    put = xr.put_trace_segments(TraceSegmentDocuments=[
        json.dumps(_frame(service, ecs_tid, _ECS)), json.dumps(_frame(service, ec2_tid, _EC2))])
    assert put["UnprocessedTraceSegments"] == [], f"segments were not accepted: {put!r}"

    every = _poll(lambda: {s["Id"]: s for s in _summaries(xr, f'service("{service}")')},
                  lambda by_id: {ecs_tid, ec2_tid} <= set(by_id),
                  description="both frames summarised under the shared service name")
    for tid, origin in ((ecs_tid, _ECS), (ec2_tid, _EC2)):
        types = sorted(i.get("Type") or "" for i in every[tid]["ServiceIds"]
                       if i.get("Name") == service)
        assert types == sorted([origin, "client"]), (
            f"the frame submitted with origin {origin!r} must list the root ServiceId typed for "
            f"its origin plus the synthesised caller of that root, typed 'client' -- both named "
            f"for the service -- got {every[tid]['ServiceIds']!r}"
        )

    for tid, origin in ((ecs_tid, _ECS), (ec2_tid, _EC2)):
        expr = f'service(id(name: "{service}", type: "{origin}"))'
        selected = _poll(lambda e=expr: sorted(s["Id"] for s in _summaries(xr, e)),
                         lambda ids, t=tid: t in ids,
                         description=f"{expr} selecting the {origin} frame")
        assert selected == [tid], (
            f"{expr} must select only the frame submitted with that origin ({tid}), selected "
            f"{selected!r}"
        )

    nodes = _poll(lambda: _root_nodes(xr, service), lambda n: len(n) >= 2,
                  description=f"two root service-graph nodes named {service}")
    assert sorted(t for _, t in nodes) == sorted([_ECS, _EC2]), (
        f"the two origins must yield two root nodes named {service}, one per type, got {nodes!r}"
    )


def _frame(service: str, trace_id: str, origin: str) -> dict:
    """The scenario's per-frame root segment, as the publishing host type reports it."""
    start = time.time() - 10.0
    return {
        "name": service, "id": _hex(8), "trace_id": trace_id, "origin": origin,
        "start_time": start, "end_time": start + 4.0,
        "http": {"request": {"method": "POST", "url": "https://quartz.example/v1/frame"},
                 "response": {"status": 200}},
        "subsegments": [{"name": "QuartzAPI", "id": _hex(8), "start_time": start + 1.0,
                         "end_time": start + 4.0}],
    }


_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


def _hex(n: int) -> str:
    return os.urandom(n).hex()


def _trace_id() -> str:
    return f"1-{int(time.time()):08x}-{_hex(12)}"


def _window() -> tuple[datetime, datetime]:
    now = datetime.now(UTC)
    return now - timedelta(minutes=15), now + timedelta(minutes=1)


def _summaries(xr, expr: str) -> list[dict]:
    """Every summary matching expr over the last 15 minutes, all pages."""
    start, end = _window()
    kw = {"StartTime": start, "EndTime": end, "FilterExpression": expr}
    out = []
    while True:
        page = xr.get_trace_summaries(**kw)
        out.extend(page["TraceSummaries"])
        if not page.get("NextToken"):
            return out
        kw["NextToken"] = page["NextToken"]


def _root_nodes(xr, service: str) -> list[tuple[str, str | None]]:
    """(Name, Type) of every Root service-graph node named service over the last 15 minutes."""
    start, end = _window()
    kw = {"StartTime": start, "EndTime": end}
    out = []
    while True:
        page = xr.get_service_graph(**kw)
        out.extend((s["Name"], s.get("Type")) for s in page["Services"]
                   if s.get("Name") == service and s.get("Root") is True)
        if not page.get("NextToken"):
            return out
        kw["NextToken"] = page["NextToken"]


def _poll(probe, predicate, *, timeout_s=_POLL_DEADLINE_S, interval_s=5.0, description="condition"):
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
