"""trace-graph-gains-a-downstream-service-written-after-the-first-read."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trace-graph-gains-a-downstream-service-written-after-the-first-read"
GROUP = "trace-graph"
SERVICES = ["xray"]


def _trace_id(epoch: float) -> str:
    return f"1-{int(epoch):08x}-{secrets.token_hex(12)}"


def _graph(xr, trace_id: str) -> list:
    """The trace's graph services; empty while the trace is not yet indexed."""
    try:
        return xr.get_trace_graph(TraceIds=[trace_id])["Services"]
    except ClientError as exc:
        err = exc.response["Error"]
        if (err.get("Code"), err.get("Message")) == ("InvalidRequestException", "Trace id not found"):
            return []
        raise


def _named(services: list, name: str) -> list:
    return [s for s in services if s.get("Name") == name and s.get("Type") != "client"]


def _wait_for(read, done, *, budget_s: float, what: str):
    """Reads until ``done(value)``; backs off from 2 s and raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A trace's graph is not frozen at its first read: a downstream segment written afterwards,
    parented on the caller's subsegment, adds its service and the caller's edge to it.
    """
    xr = ctx.client("xray")
    caller = ctx.unique_name("sim2real-up-")
    callee = ctx.unique_name("sim2real-down-")
    now = time.time()
    trace_id = _trace_id(now)
    root_id, sub_id = secrets.token_hex(8), secrets.token_hex(8)
    root = {
        "id": root_id,
        "name": caller,
        "trace_id": trace_id,
        "start_time": now - 10.0,
        "end_time": now - 8.0,
        "subsegments": [{"id": sub_id, "name": "outbound-call",
                         "start_time": now - 9.8, "end_time": now - 8.2}],
    }
    put = xr.put_trace_segments(TraceSegmentDocuments=[json.dumps(root)])
    assert put["UnprocessedTraceSegments"] == [], (
        f"the caller segment must be accepted: {put['UnprocessedTraceSegments']!r}"
    )

    budget = min(120.0, max(30.0, ((ctx.time_left() or 300.0) - 60.0) / 2))
    first = _wait_for(lambda: _graph(xr, trace_id), lambda svcs: _named(svcs, caller),
                      budget_s=budget, what="the caller's service appearing in the trace graph")
    assert not _named(first, callee), (
        f"before the downstream segment exists the graph must not name it; it held {first!r}"
    )
    caller_node = _named(first, caller)
    assert len(caller_node) == 1 and not caller_node[0].get("Edges"), (
        f"the caller alone must be one node with no outgoing edge; graph was {first!r}"
    )

    downstream = {
        "id": secrets.token_hex(8),
        "name": callee,
        "trace_id": trace_id,
        "parent_id": sub_id,
        "start_time": now - 9.6,
        "end_time": now - 8.4,
    }
    put = xr.put_trace_segments(TraceSegmentDocuments=[json.dumps(downstream)])
    assert put["UnprocessedTraceSegments"] == [], (
        f"the downstream segment must be accepted: {put['UnprocessedTraceSegments']!r}"
    )

    budget = min(150.0, max(30.0, (ctx.time_left() or 300.0) - 30.0))
    second = _wait_for(lambda: _graph(xr, trace_id), lambda svcs: _named(svcs, callee),
                       budget_s=budget, what="the downstream service appearing in the trace graph")
    callee_node = _named(second, callee)
    caller_node = _named(second, caller)
    assert len(callee_node) == 1 and len(caller_node) == 1, (
        f"the later read must hold one caller and one downstream node; graph was {second!r}"
    )
    assert callee_node[0].get("Root") is not True and caller_node[0].get("Root") is True, (
        f"the caller must stay the root and the downstream service must not be one; "
        f"caller {caller_node[0]!r}, downstream {callee_node[0]!r}"
    )
    edges = {e["ReferenceId"] for e in caller_node[0].get("Edges") or []}
    assert edges == {callee_node[0]["ReferenceId"]}, (
        f"the caller's edges must point at exactly the downstream node "
        f"{callee_node[0]['ReferenceId']!r}; they point at {sorted(edges)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
