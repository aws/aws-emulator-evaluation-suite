"""insights-filter-like-case-insensitive-flag-matches-every-casing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-filter-like-case-insensitive-flag-matches-every-casing"
GROUP = "insights"
SERVICES = ["logs"]

_DONE = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}

# One line per casing of the word, plus one line without it.
_LINES = [
    "worker-1 upstream TIMEOUT after 5s",
    "worker-2 Timeout waiting for lock",
    "worker-3 read timeout on socket",
    "worker-4 request served",
]


def _gone_ok(undo, *absent_codes: str):
    """Wrap a delete so only the resource's own absent codes are tolerated; anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _finish(logs, query_id: str, *, budget_s: float = 90.0) -> dict:
    """GetQueryResults until the query leaves Scheduled/Running; raises if it never does."""
    stop = time.monotonic() + budget_s
    while True:
        out = logs.get_query_results(queryId=query_id)
        if out["status"] in _DONE:
            return out
        if time.monotonic() > stop:
            raise AssertionError(f"query stayed {out['status']!r} for {budget_s}s")
        time.sleep(1.0)


def _messages(logs, group: str, query: str, start_s: int, end_s: int, want: int) -> list[str]:
    """Run ``query`` until it returns ``want`` rows or more (ingestion is eventually visible)."""
    stop = time.monotonic() + 150.0
    while True:
        qid = logs.start_query(
            logGroupNames=[group], startTime=start_s, endTime=end_s, queryString=query
        )["queryId"]
        out = _finish(logs, qid)
        assert out["status"] == "Complete", f"{query!r} ended {out['status']!r}, expected 'Complete'"
        got = [
            next(f["value"] for f in row if f["field"] == "@message") for row in out["results"]
        ]
        if len(got) >= want or time.monotonic() > stop:
            return got
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`filter @message like /(?i)timeout/` matches the word in every casing, while the same
    pattern without the (?i) flag matches only the lower-case line.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Filter.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqci-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _gone_ok(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="app")

    base_ms = int(time.time() * 1000) - 120_000
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="app",
        logEvents=[{"timestamp": base_ms + i * 1000, "message": m} for i, m in enumerate(_LINES)],
    )
    assert not put.get("rejectedLogEventsInfo"), (
        f"PutLogEvents rejected events: {put['rejectedLogEventsInfo']!r}"
    )

    now_s = int(time.time())
    start_s, end_s = now_s - 900, now_s + 60
    sort = " | sort @timestamp asc"

    insensitive = _messages(
        logs, group, "fields @message | filter @message like /(?i)timeout/" + sort,
        start_s, end_s, 3,
    )
    assert insensitive == _LINES[:3], (
        f"the (?i) pattern returned {insensitive!r}; expected the three casings {_LINES[:3]!r}"
    )

    sensitive = _messages(
        logs, group, "fields @message | filter @message like /timeout/" + sort, start_s, end_s, 1
    )
    assert sensitive == [_LINES[2]], (
        f"the case-sensitive pattern returned {sensitive!r}; expected only {[_LINES[2]]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
