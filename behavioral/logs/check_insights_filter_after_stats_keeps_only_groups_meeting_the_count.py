"""insights-filter-after-stats-keeps-only-groups-meeting-the-count."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-filter-after-stats-keeps-only-groups-meeting-the-count"
GROUP = "insights"
SERVICES = ["logs"]

# Planted events: service name -> how many events it writes.
_PLANTED = {"auth": 3, "billing": 1, "cart": 2, "search": 4}
_QUERY = "stats count(*) as hits by svc | filter hits >= 2 | sort svc asc"
_PLAIN = "stats count(*) as hits by svc | sort svc asc"
_FINISHED = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _undo_unless_gone(undo, *gone_codes: str):
    """Cleanup that calls ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _settled(logs, query_id: str, ctx) -> dict:
    """GetQueryResults until the query reaches a final status; raises if it never does."""
    left = ctx.time_left()
    limit = 90.0 if left is None else max(5.0, min(90.0, left - 60.0))
    stop = time.monotonic() + limit
    while True:
        answer = logs.get_query_results(queryId=query_id)
        if answer["status"] in _FINISHED:
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"query stayed {answer['status']!r} for {limit:.0f}s")
        time.sleep(1.0)


def _cells(answer: dict) -> list[dict]:
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in answer["results"]]


def _rows_once_ingested(ctx, logs, group: str, query: str, want: list[dict]) -> list[dict]:
    """Re-run ``query`` until it returns ``want``: ingested events become queryable eventually."""
    now = int(time.time())
    rows: list[dict] = []
    for _ in range(10):
        qid = logs.start_query(
            logGroupNames=[group], startTime=now - 900, endTime=now + 600, queryString=query
        )["queryId"]
        answer = _settled(logs, qid, ctx)
        assert answer["status"] == "Complete", f"{query!r} ended {answer['status']!r}"
        rows = _cells(answer)
        if rows == want:
            return rows
        time.sleep(2.0)
    raise AssertionError(f"{query!r} returned {rows!r}; expected {want!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A `filter` placed after `stats` tests the aggregate rows, so it keeps only the services whose
    count alias meets the bound, while the same stats without it returns every service.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Filter.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqfas-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _undo_unless_gone(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="svc-events")
    first_ms = int(time.time() * 1000) - 120_000
    messages = [
        json.dumps({"svc": svc, "n": i}) for svc, count in sorted(_PLANTED.items()) for i in range(count)
    ]
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="svc-events",
        logEvents=[{"timestamp": first_ms + i, "message": m} for i, m in enumerate(messages)],
    )
    assert not put.get("rejectedLogEventsInfo"), (
        f"PutLogEvents rejected planted events: {put['rejectedLogEventsInfo']!r}"
    )

    every = [{"svc": s, "hits": str(c)} for s, c in sorted(_PLANTED.items())]
    plain = _rows_once_ingested(ctx, logs, group, _PLAIN, every)
    assert plain == every, f"{_PLAIN!r} returned {plain!r}; expected every service {every!r}"

    kept = [{"svc": s, "hits": str(c)} for s, c in sorted(_PLANTED.items()) if c >= 2]
    rows = _rows_once_ingested(ctx, logs, group, _QUERY, kept)
    assert rows == kept, f"{_QUERY!r} returned {rows!r}; expected {kept!r}"
    dropped = sorted(s for s, c in _PLANTED.items() if c < 2)
    leaked = [r for r in rows if r.get("svc") in dropped]
    assert leaked == [], f"rows for services under the bound {dropped!r} were kept: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
