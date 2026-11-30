"""get-trace-graph-unissued-next-token-rejected."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-trace-graph-unissued-next-token-rejected"
GROUP = "trace-pagination"
SERVICES = ["xray"]

_FORGED_TOKEN = "Z3JhcGgtcGFnZS10b2tlbi1uZXZlci1oYW5kZWQtb3V0"


def _trace_id(epoch: float) -> str:
    return f"1-{int(epoch):08x}-{secrets.token_hex(12)}"


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _graph_names(xr, trace_id: str) -> set:
    """Service names in the trace's graph; empty while the trace is not yet indexed."""
    try:
        services = xr.get_trace_graph(TraceIds=[trace_id])["Services"]
    except ClientError as exc:
        err = exc.response["Error"]
        if (err.get("Code"), err.get("Message")) == ("InvalidRequestException", "Trace id not found"):
            return set()
        raise
    return {s.get("Name") for s in services}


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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetTraceGraph refuses a NextToken, here one it never issued, as not supported, while the
    same request without the token returns the graph of the trace written for it.
    """
    xr = ctx.client("xray")
    service = ctx.unique_name("sim2real-graphtok-")
    now = time.time()
    trace_id = _trace_id(now)
    segment = {
        "id": secrets.token_hex(8),
        "name": service,
        "trace_id": trace_id,
        "start_time": now - 3.0,
        "end_time": now - 2.5,
    }
    put = xr.put_trace_segments(TraceSegmentDocuments=[json.dumps(segment)])
    assert put["UnprocessedTraceSegments"] == [], (
        f"the segment must be accepted before the graph is graded: {put['UnprocessedTraceSegments']!r}"
    )

    budget = min(240.0, max(30.0, (ctx.time_left() or 300.0) - 40.0))
    names = _wait_for(lambda: _graph_names(xr, trace_id), lambda got: service in got,
                      budget_s=budget, what="the written trace's service appearing in its graph")
    assert service in names, f"the trace graph must name the segment's service; it named {names!r}"

    code, message = _refusal(
        lambda: xr.get_trace_graph(TraceIds=[trace_id], NextToken=_FORGED_TOKEN)
    )
    expected = ("InvalidRequestException", "NextToken is currently not supported")
    assert (code, message) == expected, (
        f"a NextToken the service never issued must be refused with {expected!r}; got code "
        f"{code!r} message {message!r}"
    )

    again = _graph_names(xr, trace_id)
    assert service in again, (
        f"after the refused page request the graph without a token must still name the "
        f"segment's service; it named {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
