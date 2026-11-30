"""service-graph-reflects-submitted-trace-topology."""
from __future__ import annotations

import datetime
import json
import random
import time

from behavioral_harness import tags

CHECK = "service-graph-reflects-submitted-trace-topology"
GROUP = 'trace-data-plane'
SERVICES = ['xray']

#: Service-graph aggregation latency on real AWS is undocumented; measured between 25 s and 65 s
#: in this account, so the budget is generous and the assertion is eventual PRESENCE. Nothing here
#: asserts a deadline: the poll expiring becomes an assertion failure about the graph's content,
#: never a claim that X-Ray was too slow. Named so simparityprobe's _declared_deadline_s sizes the
#: wrapper, and kept well under that ceiling so the check can always report its own verdict.
_GRAPH_TIMEOUT_S = 900


# ===== helpers =====
# _graph_services is paginated, since the service graph is account-wide for the window.
def _hex(n: int) -> str:
    return "".join(random.choice("0123456789abcdef") for _ in range(n))


def new_trace_id(epoch_seconds: float | None = None) -> str:
    """Generate a syntactically valid X-Ray trace ID: 1-<8 hex>-<24 hex>."""
    ts = int(epoch_seconds if epoch_seconds is not None else time.time())
    return f"1-{ts:08x}-{_hex(24)}"


def new_segment_id() -> str:
    """Generate a syntactically valid X-Ray segment ID: 16 hex chars."""
    return _hex(16)


def _poll_until(probe, predicate, timeout_s=180, interval_s=10, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _utc(ts: float) -> datetime.datetime:
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)


def _graph_services(xr, start_ts, end_ts, max_pages=30):
    """Every Service in the graph for [start_ts, end_ts], following NextToken.

    Paginated because the graph is ACCOUNT-WIDE: in a shared account other services
    can fill page one, and a membership assertion read off a single page fails for a reason that
    has nothing to do with fidelity.
    """
    out = []
    token = None
    for _ in range(max_pages):
        kw = {"StartTime": _utc(start_ts), "EndTime": _utc(end_ts)}
        if token:
            kw["NextToken"] = token
        page = xr.get_service_graph(**kw)
        out.extend(page.get("Services", []))
        token = page.get("NextToken")
        if not token:
            break
    return out


@tags("axis:happy-path", "concern:data-plane", "concern:metrics", "dp:api", "plane:data", "cap:c1")
def run(ctx) -> None:
    """GetServiceGraph aggregates a segment with a `namespace: "remote"` subsegment into a
    caller node whose edge points at an inferred remote callee and whose statistics count the
    one OK request, while a window ending before the submission contains neither name.
    """
    xr = ctx.client("xray")
    now = time.time()
    caller_name = "sim2real-behav-xray-sg-caller-" + _hex(6)
    callee_name = "sim2real-behav-xray-sg-callee-" + _hex(6)

    # The negative window is read BEFORE the write. Read after, aggregation latency would make it
    # pass vacuously -- the names would be absent because nothing had been aggregated yet.
    stale_start, stale_end = now - 3600, now - 1800
    names_before = {s.get("Name") for s in _graph_services(xr, stale_start, stale_end)}
    assert caller_name not in names_before and callee_name not in names_before, (
        f"the service graph already contained the freshly generated probe names before they were "
        f"submitted: {sorted(n for n in names_before if n in (caller_name, callee_name))!r}"
    )

    trace_id = new_trace_id(now)
    seg_id = new_segment_id()
    sub_id = new_segment_id()
    start_time, end_time = now - 1.5, now
    segment = {
        "id": seg_id, "name": caller_name, "trace_id": trace_id,
        "start_time": start_time, "end_time": end_time,
        "http": {"request": {"method": "GET", "url": "https://example.invalid/sg"},
                 "response": {"status": 200}},
        "subsegments": [{"id": sub_id, "name": callee_name, "namespace": "remote",
                         "start_time": start_time + 0.2, "end_time": end_time - 0.2}],
    }
    put = xr.put_trace_segments(TraceSegmentDocuments=[json.dumps(segment)])
    assert put.get("UnprocessedTraceSegments", []) == [], (
        f"the segment was not accepted, so nothing below is about the service graph: {put!r}"
    )

    services = _poll_until(
        lambda: _graph_services(xr, now - 600, time.time() + 300),
        lambda svcs: {s.get("Name") for s in svcs} >= {caller_name, callee_name},
        timeout_s=_GRAPH_TIMEOUT_S,
        interval_s=15,
        description="both the submitted service and its inferred remote callee present as graph nodes",
    )

    callers = [s for s in services if s.get("Name") == caller_name and s.get("Root") is True]
    assert len(callers) == 1, (
        f"the submitted service must appear exactly once as a Root graph node; an emulator "
        f"returning a constant empty Services list gets full marks on both shipped "
        f"GetServiceGraph checks: saw "
        f"{[(s.get('Name'), s.get('Root'), s.get('Type')) for s in services if s.get('Name') in (caller_name, callee_name)]!r}"
    )
    caller = callers[0]
    callees = [s for s in services if s.get("Name") == callee_name]
    assert len(callees) == 1, (
        f"the one remote-namespace subsegment must produce exactly one callee node, got {callees!r}"
    )
    callee = callees[0]

    assert caller["State"] == "active", (
        f"a service that submitted a segment is active, got {caller.get('State')!r}"
    )
    assert callee["Type"] == "remote", (
        f"a node inferred from a namespace=remote subsegment must be typed remote -- the type is "
        f"how the service map distinguishes a traced service from a downstream it only inferred: "
        f"got {callee.get('Type')!r}"
    )
    assert callee["State"] == "passive", (
        f"the callee submitted no segment of its own, so X-Ray knows it only passively, got "
        f"{callee.get('State')!r}"
    )
    assert callee.get("Edges") == [], (
        f"nothing downstream of the inferred callee was traced, so it must have no outbound "
        f"edges, got {callee.get('Edges')!r}"
    )

    edge_refs = {e["ReferenceId"] for e in caller.get("Edges") or []}
    assert callee["ReferenceId"] in edge_refs, (
        f"no edge runs from the caller to the callee, so the topology was not derived -- only the "
        f"nodes. Caller edges {caller.get('Edges')!r}, callee ReferenceId "
        f"{callee['ReferenceId']!r}"
    )

    # X-Ray also draws the caller's own caller: a client node that appears in no submitted bytes.
    clients = [s for s in services
               if s.get("Name") == caller_name and s.get("Type") == "client"]
    assert len(clients) == 1, (
        f"X-Ray synthesises exactly one client node for a traced root service, got {clients!r}"
    )
    assert {e["ReferenceId"] for e in clients[0].get("Edges") or []} \
        == {caller["ReferenceId"]}, (
        f"the synthesised client node's only edge must point at the root service, got "
        f"{clients[0]!r}"
    )

    stats = caller["SummaryStatistics"]
    assert stats["TotalCount"] == 1, (
        f"exactly one request was submitted under this unique service name, so the aggregate must "
        f"count one: {stats!r}"
    )
    assert stats["OkCount"] == 1, (
        f"the submitted segment carried no error/fault/throttle member, so it must count as OK: "
        f"{stats!r}"
    )
    assert stats["ErrorStatistics"]["TotalCount"] == 0, (
        f"a clean segment must contribute no errors: {stats!r}"
    )
    assert stats["FaultStatistics"]["TotalCount"] == 0, (
        f"a clean segment must contribute no faults: {stats!r}"
    )
    edge_stats = [e["SummaryStatistics"] for e in caller["Edges"]
                  if e["ReferenceId"] == callee["ReferenceId"]][0]
    assert edge_stats["TotalCount"] == 1, (
        f"the edge carries the one call the subsegment recorded, not a copy of the node's own "
        f"count: {edge_stats!r}"
    )
    assert edge_stats["OkCount"] == 1, edge_stats


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
