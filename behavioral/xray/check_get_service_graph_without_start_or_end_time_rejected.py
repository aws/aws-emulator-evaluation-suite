"""get-service-graph-without-start-or-end-time-rejected."""
from __future__ import annotations

import json
import os
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-service-graph-without-start-or-end-time-rejected"
GROUP = "service-graph"
SERVICES = ["xray"]

_NULL = "Value null at '{}' failed to satisfy constraint: Member must not be null"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _segment(service: str, now: float) -> str:
    trace_id = f"1-{int(now):08x}-{os.urandom(12).hex()}"
    return json.dumps({
        "id": os.urandom(8).hex(), "trace_id": trace_id, "name": service,
        "start_time": now - 0.25, "end_time": now,
        "http": {"request": {"method": "GET", "url": "https://example.com/window"},
                 "response": {"status": 200}},
    })


def _own_node(xr, service: str, start: float, end: float):
    """The graph node named ``service`` in the [start, end] window, or None."""
    for page in xr.get_paginator("get_service_graph").paginate(StartTime=start, EndTime=end):
        for node in page["Services"]:
            if node.get("Name") == service:
                return node
    return None


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetServiceGraph needs both window bounds: with both it maps a segment just written, and a
    request that omits StartTime, EndTime or both is refused naming each missing bound."""
    xr = ctx.client("xray")
    unchecked = ctx.client("xray", config=Config(parameter_validation=False))
    service = ctx.unique_name("sim2real-sgw-")
    written = time.time()

    put = xr.put_trace_segments(TraceSegmentDocuments=[_segment(service, written)])
    assert put["UnprocessedTraceSegments"] == [], (
        f"the segment was not accepted: {put['UnprocessedTraceSegments']!r}"
    )

    start = written - 300
    deadline = time.monotonic() + 180
    while True:
        # the graph is built from segments asynchronously; poll until the node is mapped
        node = _own_node(xr, service, start, time.time() + 60)
        if node is not None:
            break
        assert time.monotonic() < deadline, f"no node named {service!r} appeared in the graph"
        time.sleep(2)
    assert node["SummaryStatistics"]["TotalCount"] == 1, (
        f"the node counted {node['SummaryStatistics']['TotalCount']!r} requests, expected 1"
    )

    end = time.time() + 60
    got = _refusal(lambda: unchecked.get_service_graph(EndTime=end))
    assert got == ("ValidationException", "1 validation error detected: " + _NULL.format("startTime")), (
        f"GetServiceGraph without StartTime gave {got!r}"
    )
    got = _refusal(lambda: unchecked.get_service_graph(StartTime=start))
    assert got == ("ValidationException", "1 validation error detected: " + _NULL.format("endTime")), (
        f"GetServiceGraph without EndTime gave {got!r}"
    )
    got = _refusal(lambda: unchecked.get_service_graph())
    both = "2 validation errors detected: " + "; ".join(_NULL.format(m) for m in ("startTime", "endTime"))
    assert got == ("ValidationException", both), f"GetServiceGraph with no window gave {got!r}"

    again = _own_node(unchecked, service, start, end)
    assert again is not None and again["SummaryStatistics"]["TotalCount"] == 1, (
        f"the same window with both bounds no longer maps the node: {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
