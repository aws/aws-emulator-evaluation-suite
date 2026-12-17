"""get-time-series-service-statistics-unissued-next-token-rejected."""
from __future__ import annotations

import json
import secrets
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-time-series-service-statistics-unissued-next-token-rejected"
GROUP = "statistics-pagination"
SERVICES = ["xray"]

# Base64 of text no statistics answer ever carried.
_UNISSUED = "c3RhdGlzdGljcy1wYWdlLW5ldmVyLWlzc3VlZC1oZXJl"


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused, but it answered {answer!r}")


def _requests_counted(xr, query: dict) -> int:
    """Total requests over every page the query's own NextTokens lead to."""
    total = 0
    kwargs = dict(query)
    for _ in range(20):
        page = xr.get_time_series_service_statistics(**kwargs)
        for point in page["TimeSeriesServiceStatistics"]:
            total += (point.get("ServiceSummaryStatistics") or {}).get("TotalCount", 0)
        if not page.get("NextToken"):
            return total
        kwargs = dict(query, NextToken=page["NextToken"])
    raise AssertionError("the statistics walk did not finish within 20 pages")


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
    """GetTimeSeriesServiceStatistics refuses a NextToken it never issued, while the same query
    without it counts the request the check submitted, before and after the refusal.
    """
    xr = ctx.client("xray")
    service = ctx.unique_name("sim2real-tsstok-")
    now = time.time()
    put = xr.put_trace_segments(TraceSegmentDocuments=[json.dumps({
        "id": secrets.token_hex(8), "name": service,
        "trace_id": f"1-{int(now):08x}-{secrets.token_hex(12)}",
        "start_time": now - 2.0, "end_time": now - 1.5, "origin": "AWS::EC2::Instance",
        "http": {"request": {"method": "GET", "url": "https://example.com/item"},
                 "response": {"status": 200}},
    })])
    assert put["UnprocessedTraceSegments"] == [], (
        f"the segment must be accepted: {put['UnprocessedTraceSegments']!r}"
    )

    query = {
        "StartTime": datetime.fromtimestamp(now - 600, tz=timezone.utc),
        "EndTime": datetime.fromtimestamp(now + 120, tz=timezone.utc),
        "EntitySelectorExpression": f'service(id(name: "{service}"))',
        "Period": 60,
    }
    budget = min(240.0, max(30.0, (ctx.time_left() or 300.0) - 30.0))
    counted = _poll(lambda: _requests_counted(xr, query), lambda n: n >= 1, budget_s=budget,
                    what="the submitted request in the service's statistics")
    assert counted == 1, f"the statistics must count the one submitted request; counted {counted}"

    code, message = _refusal(
        lambda: xr.get_time_series_service_statistics(**query, NextToken=_UNISSUED)
    )
    expected = ("InvalidRequestException", f"Invalid token {_UNISSUED}")
    assert (code, message) == expected, (
        f"an unissued NextToken must be refused with {expected!r}; got {(code, message)!r}"
    )

    again = _requests_counted(xr, query)
    assert again == 1, f"after the refusal the query must still count one request; counted {again}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
