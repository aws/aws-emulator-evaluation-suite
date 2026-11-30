"""trace-graph-single-read-holds-every-node-once."""
from __future__ import annotations

import json
import secrets
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "trace-graph-single-read-holds-every-node-once"
GROUP = "trace-graph-completeness"
SERVICES = ["xray"]

# Four service segments in one trace, each calling 380 distinct remote hosts: about 62 kB per
# document, just under the 64 kB segment document limit.
_SERVICES_IN_TRACE = 4
_CALLEES_PER_SERVICE = 380
_MAX_PAGES = 50


def _trace_id(epoch: float) -> str:
    return f"1-{int(epoch):08x}-{secrets.token_hex(12)}"


def _segment(trace_id: str, name: str, callees: list[str], now: float) -> str:
    return json.dumps({
        "id": secrets.token_hex(8),
        "name": name,
        "trace_id": trace_id,
        "start_time": now - 3.0,
        "end_time": now,
        "subsegments": [
            {"id": secrets.token_hex(8), "name": host, "namespace": "remote",
             "start_time": now - 2.5, "end_time": now - 0.5}
            for host in callees
        ],
    })


def _walk(xr, trace_id: str) -> list[dict]:
    """Every GetTraceGraph page for ``trace_id``; a NextToken, if one is returned, is followed."""
    pages, token = [], None
    while len(pages) < _MAX_PAGES:
        kw = {"TraceIds": [trace_id]}
        if token:
            kw["NextToken"] = token
        page = xr.get_trace_graph(**kw)
        pages.append(page)
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError(
        f"GetTraceGraph still handed out a NextToken after {_MAX_PAGES} pages; page sizes "
        f"{[len(p['Services']) for p in pages]!r}"
    )


def _complete_walk(xr, trace_id: str, wanted: set[str], budget_s: float) -> list[dict]:
    """Walk the graph until every name in ``wanted`` is on some page; the trace indexes later."""
    deadline = time.monotonic() + budget_s
    delay, last = 2.0, None
    while True:
        try:
            pages = _walk(xr, trace_id)
            seen = {s["Name"] for p in pages for s in p["Services"]}
            if wanted <= seen:
                return pages
            last = f"{len(wanted - seen)} of {len(wanted)} names still missing"
        except ClientError as exc:
            err = exc.response["Error"]
            # The trace is refused as an invalid request until X-Ray has indexed it.
            if err["Code"] != "InvalidRequestException":
                raise
            last = f"refused while indexing: {err.get('Message')!r}"
        if time.monotonic() + delay > deadline:
            raise AssertionError(f"the trace graph never became complete: {last}")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetTraceGraph over one trace of four services and 1520 remote subsegments returns every
    node exactly once (unique ReferenceId), and every service edge resolves to one of its hosts.
    A NextToken is followed if returned; AWS returns this graph in a single response.

    Reference: https://docs.aws.amazon.com/xray/latest/api/API_GetTraceGraph.html
    """
    xr = ctx.client("xray")
    now = time.time()
    trace_id = _trace_id(now)
    prefix = ctx.unique_name("xray-graph-")
    callers = [f"{prefix}-svc{i}" for i in range(_SERVICES_IN_TRACE)]
    callees = {c: [f"{c}-host{j:03d}" for j in range(_CALLEES_PER_SERVICE)] for c in callers}

    put = xr.put_trace_segments(
        TraceSegmentDocuments=[_segment(trace_id, c, callees[c], now) for c in callers]
    )
    assert put["UnprocessedTraceSegments"] == [], (
        f"all {len(callers)} segments must be accepted: {put['UnprocessedTraceSegments']!r}"
    )

    every_callee = {h for hosts in callees.values() for h in hosts}
    pages = _complete_walk(xr, trace_id, every_callee | set(callers), budget_s=240.0)
    nodes = [s for p in pages for s in p["Services"]]

    refs = [s["ReferenceId"] for s in nodes]
    assert len(refs) == len(set(refs)), (
        f"{len(refs) - len(set(refs))} ReferenceId(s) repeat in the graph of {len(refs)} node(s)"
    )

    remote = [s["Name"] for s in nodes if s.get("Type") == "remote"]
    assert sorted(remote) == sorted(every_callee), (
        f"each of {len(every_callee)} remote hosts must appear once as a remote node; got "
        f"{len(remote)} remote node(s), {len(set(remote))} distinct, "
        f"{len(every_callee - set(remote))} missing"
    )
    services = sorted(s["Name"] for s in nodes if s.get("Type") is None)
    assert services == sorted(callers), (
        f"each segment's service must appear once as an untyped service node, got {services!r}"
    )
    clients = sorted(s["Name"] for s in nodes if s.get("Type") == "client")
    assert clients == sorted(callers), (
        f"X-Ray adds one client node per traced service, got {clients!r}"
    )
    assert len(nodes) == len(every_callee) + 2 * len(callers), (
        f"the graph holds {len(nodes)} node(s); expected {len(every_callee)} remote hosts plus "
        f"{len(callers)} services and their {len(callers)} clients, types "
        f"{sorted({str(s.get('Type')) for s in nodes})!r}"
    )

    by_ref = {s["ReferenceId"]: s for s in nodes}
    for caller in callers:
        node = next(s for s in nodes if s["Name"] == caller and s.get("Type") is None)
        targets = [by_ref.get(e["ReferenceId"]) for e in node["Edges"]]
        assert None not in targets, (
            f"{sum(t is None for t in targets)} edge(s) of a service point at no node in the graph"
        )
        reached = sorted(t["Name"] for t in targets)
        assert reached == sorted(callees[caller]), (
            f"a service's edges must reach exactly its own {len(callees[caller])} hosts; it "
            f"reaches {len(reached)}, {len(set(reached) - set(callees[caller]))} foreign"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
