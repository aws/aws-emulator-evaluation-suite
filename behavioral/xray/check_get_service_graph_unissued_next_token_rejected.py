"""get-service-graph-unissued-next-token-rejected."""
from __future__ import annotations

import json
import secrets
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-service-graph-unissued-next-token-rejected"
GROUP = "service-graph-pagination"
SERVICES = ["xray"]

# Base64 of text no service graph answer ever carried.
_UNISSUED = "c2VydmljZS1tYXAtY3Vyc29yLW5ldmVyLWhhbmRlZC1vdXQ="


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused, but it answered {answer!r}")


def _node_names(xr, window: dict) -> list:
    """Every non-client node name over the pages the graph's own NextTokens lead to."""
    names = []
    kwargs = dict(window)
    for _ in range(20):
        page = xr.get_service_graph(**kwargs)
        names += [s.get("Name") for s in page["Services"] if s.get("Type") != "client"]
        if not page.get("NextToken"):
            return names
        kwargs = dict(window, NextToken=page["NextToken"])
    raise AssertionError("the service graph walk did not finish within 20 pages")


def _poll(read, done, *, budget_s: float, what: str):
    """Reads until ``done(value)``, backing off from 2 s; raises when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetServiceGraph refuses a NextToken it never issued with InvalidRequestException 'NextToken
    is currently not supported', while the same window without a token holds the submitted
    service's node once, before and after the refusal.
    """
    xr = ctx.client("xray")
    service = ctx.unique_name("sim2real-sgtok-")
    now = time.time()
    put = xr.put_trace_segments(TraceSegmentDocuments=[json.dumps({
        "id": secrets.token_hex(8), "name": service,
        "trace_id": f"1-{int(now):08x}-{secrets.token_hex(12)}",
        "start_time": now - 2.0, "end_time": now - 1.0,
    })])
    assert put["UnprocessedTraceSegments"] == [], (
        f"the segment must be accepted: {put['UnprocessedTraceSegments']!r}"
    )

    window = {
        "StartTime": datetime.fromtimestamp(now - 900, tz=timezone.utc),
        "EndTime": datetime.fromtimestamp(now + 120, tz=timezone.utc),
    }
    budget = min(240.0, max(30.0, (ctx.time_left() or 300.0) - 30.0))
    names = _poll(lambda: _node_names(xr, window), lambda n: service in n, budget_s=budget,
                  what="the submitted service's node in the service graph")
    assert names.count(service) == 1, (
        f"the graph must hold the submitted service's node once; it appears {names.count(service)} "
        "times"
    )

    code, message = _refusal(lambda: xr.get_service_graph(**window, NextToken=_UNISSUED))
    expected = ("InvalidRequestException", "NextToken is currently not supported")
    assert (code, message) == expected, (
        f"an unissued NextToken must be refused with {expected!r}; got {(code, message)!r}"
    )

    again = _node_names(xr, window)
    assert again.count(service) == 1, (
        f"after the refusal the window must still hold the node once; it appears "
        f"{again.count(service)} times"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
