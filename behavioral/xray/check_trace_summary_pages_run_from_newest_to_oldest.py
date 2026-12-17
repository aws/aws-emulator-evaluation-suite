"""trace-summary-pages-run-from-newest-to-oldest."""
from __future__ import annotations

import json
import secrets
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "trace-summary-pages-run-from-newest-to-oldest"
GROUP = "trace-query"
SERVICES = ["xray"]

_TRACES = 200
_SPACING_S = 20
_BATCH = 50


def _segment(marker: str, started: datetime) -> tuple[str, str]:
    """One closed root segment of a fresh trace that began at ``started``."""
    trace_id = f"1-{int(started.timestamp()):08x}-{secrets.token_hex(12)}"
    doc = {
        "name": "sim2real-paging-svc",
        "id": secrets.token_hex(8),
        "trace_id": trace_id,
        "start_time": started.timestamp(),
        "end_time": started.timestamp() + 0.25,
        "annotations": {"paging_marker": marker},
    }
    return trace_id, json.dumps(doc)


def _read_all_pages(xray, start, end, expression):
    """Every page of one GetTraceSummaries query, as a list of summary lists."""
    pages = []
    token = None
    while True:
        extra = {"NextToken": token} if token else {}
        page = xray.get_trace_summaries(
            StartTime=start, EndTime=end, FilterExpression=expression, Sampling=False, **extra
        )
        pages.append(page["TraceSummaries"])
        token = page.get("NextToken")
        if not token:
            return pages
        assert len(pages) < 50, f"query kept handing out NextToken after {len(pages)} pages"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A trace-summary query that spans several pages starts with the newest traces: every trace on
    an earlier page started no earlier than any trace on a later one, and the pages hold each
    ingested trace exactly once.

    Reference: https://docs.aws.amazon.com/xray/latest/api/API_GetTraceSummaries.html
    """
    xray = ctx.client("xray")
    marker = ctx.unique_name("sim2real-paging-")
    now = datetime.now(timezone.utc)

    started_at = {}
    documents = []
    for i in range(_TRACES):
        started = now - timedelta(seconds=30 + i * _SPACING_S)
        trace_id, doc = _segment(marker, started)
        started_at[trace_id] = int(started.timestamp())
        documents.append(doc)
    for k in range(0, len(documents), _BATCH):
        put = xray.put_trace_segments(TraceSegmentDocuments=documents[k:k + _BATCH])
        assert put.get("UnprocessedTraceSegments") == [], (
            f"segments {k}..{k + _BATCH} were not accepted: {put.get('UnprocessedTraceSegments')!r}"
        )

    window_start = now - timedelta(seconds=30 + _TRACES * _SPACING_S + 300)
    window_end = now + timedelta(minutes=2)
    expression = f'annotation.paging_marker = "{marker}"'

    # Summaries are indexed asynchronously; re-read the whole paged result until every trace shows.
    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else min(240.0, left - 30))
    pages = []
    while True:
        pages = _read_all_pages(xray, window_start, window_end, expression)
        if sum(len(p) for p in pages) >= _TRACES or time.monotonic() > deadline:
            break
        time.sleep(2)

    seen = [s["Id"] for page in pages for s in page]
    assert len(seen) == len(set(seen)), (
        f"a trace appeared on more than one page: {len(seen) - len(set(seen))} duplicates"
    )
    assert set(seen) == set(started_at), (
        f"pages held {len(set(seen))} of {_TRACES} traces; "
        f"missing={len(set(started_at) - set(seen))}, foreign={len(set(seen) - set(started_at))}"
    )

    filled = [page for page in pages if page]
    assert len(filled) >= 2, (
        f"{_TRACES} matching traces came back on {len(filled)} non-empty page(s), not several"
    )
    for n in range(len(filled) - 1):
        oldest_here = min(started_at[s["Id"]] for s in filled[n])
        newest_next = max(started_at[s["Id"]] for s in filled[n + 1])
        assert oldest_here >= newest_next, (
            f"page {n} reaches back to a trace started at {oldest_here}, but page {n + 1} holds "
            f"one started later, at {newest_next}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
