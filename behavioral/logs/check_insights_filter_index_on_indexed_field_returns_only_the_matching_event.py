"""insights-filter-index-on-indexed-field-returns-only-the-matching-event."""
from __future__ import annotations

import json
import time
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-filter-index-on-indexed-field-returns-only-the-matching-event"
GROUP = "insights"
SERVICES = ['logs']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll_until(probe, predicate, *, timeout_s: float, interval_s: float, description: str):
    """Bounded retry on an observable condition. RAISES on timeout, never returns its last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not observed within {timeout_s}s; last saw {last!r}")


def _make_group(ctx, logs, prefix: str, **kw) -> str:
    group = ctx.unique_name(prefix)
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK}, **kw)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    return group


def _put(logs, group: str, stream: str, messages, *, back_ms: int = 60_000) -> int:
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    base = int(time.time() * 1000) - back_ms
    resp = logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": base + i, "message": m} for i, m in enumerate(messages)],
    )
    assert not resp.get("rejectedLogEventsInfo"), f"events rejected: {resp['rejectedLogEventsInfo']!r}"
    return base


_TERMINAL = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _run_query(logs, groups, query: str, *, timeout_s: float = 120.0) -> dict:
    now = int(time.time())
    qid = logs.start_query(
        logGroupNames=groups, startTime=now - 3600, endTime=now + 300, queryString=query
    )["queryId"]
    return _poll_until(
        lambda: logs.get_query_results(queryId=qid),
        lambda r: r["status"] in _TERMINAL,
        timeout_s=timeout_s, interval_s=1.0, description=f"query {query!r} reaches a terminal status",
    )


def _rows(resp) -> list[dict]:
    return [{f["field"]: f["value"] for f in row if f["field"] != "@ptr"} for row in resp["results"]]


def _query_until(logs, groups, query: str, predicate, *, what: str, budget_s: float = 180.0) -> list[dict]:
    """Ingestion is eventually consistent: re-run the query until its rows satisfy ``predicate``.
    A query that ends Failed is graded at once, because a Failed query never becomes Complete."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        resp = _run_query(logs, groups, query)
        assert resp["status"] == "Complete", (
            f"{what}: {query!r} ended {resp['status']!r}; a documented query must complete"
        )
        rows = _rows(resp)
        if predicate(rows):
            return rows
        last = rows
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: {query!r} never returned the expected rows in {budget_s}s; last={last!r}")
        time.sleep(3)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With a field index policy on requestId, `filterIndex requestId = 'r2'` is accepted and
    returns exactly the one event carrying that value."""
    logs = ctx.client("logs")
    group = _make_group(ctx, logs, "sim2real-behav-lqfi-")
    logs.put_index_policy(logGroupIdentifier=group, policyDocument=json.dumps({"Fields": ["requestId"]}))
    ctx.on_cleanup(_teardown(lambda: logs.delete_index_policy(logGroupIdentifier=group), "ResourceNotFoundException"))
    _put(logs, group, "s", [json.dumps({"requestId": f"r{i}", "v": i}) for i in range(4)])
    query = "filterIndex requestId = 'r2' | fields v"
    try:
        rows = _query_until(logs, [group], query, lambda r: bool(r), what="filterIndex")
    except ClientError as exc:
        raise AssertionError(f"{query!r} was refused at StartQuery: {exc.response['Error']!r}") from exc
    assert rows == [{"v": "2"}], f"{query!r} returned {rows!r}; expected exactly [{{'v': '2'}}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
