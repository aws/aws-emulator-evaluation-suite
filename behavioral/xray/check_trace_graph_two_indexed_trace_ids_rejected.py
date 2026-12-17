"""trace-graph-two-indexed-trace-ids-rejected."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trace-graph-two-indexed-trace-ids-rejected"
GROUP = "trace-graph"
SERVICES = ["xray"]


def _fresh_trace_id(epoch: float) -> str:
    return f"1-{int(epoch):08x}-{secrets.token_hex(12)}"


def _caller_document(trace_id: str, service: str, host: str, at: float) -> str:
    return json.dumps({
        "id": secrets.token_hex(8),
        "name": service,
        "trace_id": trace_id,
        "start_time": at - 3.0,
        "end_time": at - 1.0,
        "subsegments": [{"id": secrets.token_hex(8), "name": host, "namespace": "remote",
                         "start_time": at - 2.5, "end_time": at - 1.5}],
    })


def _refused(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises with its answer."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused, it returned {out!r}")


def _graph_names(xr, trace_id: str) -> list[str]:
    """Sorted node names of the graph of one trace, every NextToken followed."""
    names, token = [], None
    for _ in range(20):
        req = {"TraceIds": [trace_id]}
        if token:
            req["NextToken"] = token
        out = xr.get_trace_graph(**req)
        names += [s["Name"] for s in out["Services"]]
        token = out.get("NextToken")
        if not token:
            return sorted(names)
    raise AssertionError("GetTraceGraph kept returning a NextToken after 20 pages")


def _indexed_graph(xr, trace_id: str, wanted: set[str], budget_s: float) -> list[str]:
    """Polls the trace's graph until every wanted name is in it; the trace is indexed later."""
    deadline = time.monotonic() + budget_s
    pause, last = 2.0, None
    while True:
        try:
            names = _graph_names(xr, trace_id)
            if wanted <= set(names):
                return names
            last = f"names so far {names!r}"
        except ClientError as exc:
            # An unindexed trace is answered as an invalid request.
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise
            last = f"refused: {exc.response['Error'].get('Message')!r}"
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"the graph of a written trace never held {sorted(wanted)!r}: {last}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetTraceGraph refuses a request naming two trace IDs even when each is indexed and served
    alone, and the refusal leaves each trace's own graph free of the other's services.

    Reference: https://docs.aws.amazon.com/xray/latest/api/API_GetTraceGraph.html
    """
    xr = ctx.client("xray")
    at = time.time()
    stem = ctx.unique_name("xray-twoid-")
    first, second = _fresh_trace_id(at), _fresh_trace_id(at)
    first_svc, second_svc = f"{stem}-alpha", f"{stem}-beta"
    first_host, second_host = f"{stem}-alpha-store", f"{stem}-beta-store"

    put = xr.put_trace_segments(TraceSegmentDocuments=[
        _caller_document(first, first_svc, first_host, at),
        _caller_document(second, second_svc, second_host, at),
    ])
    assert put["UnprocessedTraceSegments"] == [], (
        f"both segments must be accepted: {put['UnprocessedTraceSegments']!r}"
    )

    budget = min(240.0, max(40.0, ((ctx.time_left() or 300.0) - 40.0) / 2))
    alone_first = _indexed_graph(xr, first, {first_svc, first_host}, budget)
    alone_second = _indexed_graph(xr, second, {second_svc, second_host}, budget)
    assert second_svc not in alone_first and second_host not in alone_first, (
        f"the first trace's graph must hold none of the second trace's nodes: {alone_first!r}"
    )
    assert first_svc not in alone_second and first_host not in alone_second, (
        f"the second trace's graph must hold none of the first trace's nodes: {alone_second!r}"
    )

    got = _refused(lambda: xr.get_trace_graph(TraceIds=[first, second]))
    want = ("InvalidRequestException", "Currently only one trace Id is supported")
    assert got == want, f"two indexed trace IDs in one request must be refused with {want!r}; got {got!r}"

    got_reversed = _refused(lambda: xr.get_trace_graph(TraceIds=[second, first]))
    assert got_reversed == want, (
        f"the refusal must not depend on the order of the two IDs; got {got_reversed!r}"
    )

    after_first = _graph_names(xr, first)
    after_second = _graph_names(xr, second)
    assert after_first == alone_first, (
        f"after the refusals the first trace alone must still return {alone_first!r}; got {after_first!r}"
    )
    assert after_second == alone_second, (
        f"after the refusals the second trace alone must still return {alone_second!r}; "
        f"got {after_second!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
