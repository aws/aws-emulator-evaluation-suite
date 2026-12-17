"""get-trace-summaries-walk-returns-older-hours-on-later-pages-each-trace-once."""
from __future__ import annotations

import json
import secrets
import time
from datetime import datetime, timezone

from behavioral_harness import tags

CHECK = "get-trace-summaries-walk-returns-older-hours-on-later-pages-each-trace-once"
GROUP = "trace-pagination"
SERVICES = ["xray"]

_HOUR = 3600
_MAX_PAGES = 12


def _segment(service: str, at: float) -> tuple:
    """A closed root segment starting at ``at``, in a trace whose id carries the same epoch."""
    trace_id = f"1-{int(at):08x}-{secrets.token_hex(12)}"
    doc = {
        "id": secrets.token_hex(8), "name": service, "trace_id": trace_id,
        "start_time": at, "end_time": at + 0.25,
    }
    return trace_id, json.dumps(doc)


def _walk(xr, query: dict) -> list:
    """Every page of one GetTraceSummaries walk, as (trace ids in page order, NextToken)."""
    pages = []
    token = None
    while True:
        kwargs = dict(query)
        if token:
            kwargs["NextToken"] = token
        resp = xr.get_trace_summaries(**kwargs)
        token = resp.get("NextToken")
        pages.append(([s["Id"] for s in resp["TraceSummaries"]], token))
        if not token:
            return pages
        if len(pages) >= _MAX_PAGES:
            raise AssertionError(f"the walk did not end within {_MAX_PAGES} pages: {pages!r}")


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A GetTraceSummaries walk over three clock hours lists traces newest first across its
    pages: each trace of an older hour comes on a later page, each once, and the last page ends it.

    Reference: https://docs.aws.amazon.com/xray/latest/api/API_GetTraceSummaries.html
    """
    xr = ctx.client("xray")
    service = ctx.unique_name("sim2real-tsum-walk-")
    now = time.time()
    hour_start = now - now % _HOUR
    # One trace in the current hour and one in the middle of each of the two hours before it.
    moments = [hour_start + (now - hour_start) / 2, hour_start - _HOUR / 2, hour_start - 3 * _HOUR / 2]
    newest_first = []
    for at in moments:
        trace_id, doc = _segment(service, at)
        put = xr.put_trace_segments(TraceSegmentDocuments=[doc])
        assert put["UnprocessedTraceSegments"] == [], (
            f"the segment starting at {at:.0f} must be accepted: {put['UnprocessedTraceSegments']!r}"
        )
        newest_first.append(trace_id)

    query = {
        "StartTime": datetime.fromtimestamp(hour_start - 2 * _HOUR, tz=timezone.utc),
        "EndTime": datetime.fromtimestamp(now + 60, tz=timezone.utc),
        "FilterExpression": f'service("{service}")',
    }

    def every_trace(pages) -> bool:
        return set(newest_first) <= {t for ids, _ in pages for t in ids}

    budget = min(240.0, max(30.0, (ctx.time_left() or 300.0) - 30.0))
    pages = _poll(lambda: _walk(xr, query), every_trace, budget_s=budget,
                  what="all three traces in one GetTraceSummaries walk")

    listed = [t for ids, _ in pages for t in ids]
    assert sorted(listed) == sorted(newest_first), (
        f"the walk must list each of the three traces exactly once and nothing else; it listed "
        f"{listed!r}, expected {newest_first!r}"
    )
    page_of = {t: i for i, (ids, _) in enumerate(pages) for t in ids}
    positions = [page_of[t] for t in newest_first]
    assert positions[0] < positions[1] < positions[2], (
        f"each older hour's trace must come on a later page than the newer ones; pages for the "
        f"newest-to-oldest traces were {positions!r} of {len(pages)}"
    )
    assert all(token for _, token in pages[:-1]) and pages[-1][1] is None, (
        f"every page but the last must carry a NextToken and the last none; tokens present "
        f"{[token is not None for _, token in pages]!r}"
    )

    # A second walk from the start is the same walk: the same traces on the same pages.
    again = _walk(xr, query)
    assert [ids for ids, _ in again] == [ids for ids, _ in pages], (
        f"walking the same query again must return the same pages; first {pages!r}, then {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
