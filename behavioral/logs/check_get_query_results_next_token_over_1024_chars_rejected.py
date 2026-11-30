"""get-query-results-next-token-over-1024-chars-rejected."""

from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-query-results-next-token-over-1024-chars-rejected"
GROUP = "insights-query-validation"
SERVICES = ["logs"]

TOKEN_MAX = 1024
LINES = ["alpha one", "bravo two", "charlie three"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _undo(fn, *gone: str):
    """A cleanup running ``fn``; only the resource's own not-found codes count as already gone."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _messages(result: dict) -> list[str]:
    return sorted(
        f["value"] for row in result["results"] for f in row if f["field"] == "@message"
    )


def _finished_query(logs, group: str, start_s: int, end_s: int) -> str:
    """Run a query until a Complete run sees every ingested line; returns that query's id."""
    for _ in range(8):
        qid = logs.start_query(
            logGroupName=group,
            startTime=start_s,
            endTime=end_s,
            queryString="fields @message | sort @timestamp asc | limit 50",
        )["queryId"]
        for attempt in range(30):
            res = logs.get_query_results(queryId=qid)
            if res["status"] not in ("Scheduled", "Running"):
                break
            time.sleep(min(1 + attempt, 5))
        assert res["status"] == "Complete", f"the query ended {res['status']!r}, want 'Complete'"
        if _messages(res) == sorted(LINES):
            return qid
        # Freshly ingested events reach Insights after a short delay; query again.
        time.sleep(5)
    raise AssertionError(f"no Complete query returned the {len(LINES)} ingested lines")


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetQueryResults follows the nextToken a one-row page returns to the remaining rows, and
    refuses a 1025-character nextToken while the same query's results stay readable.
    """
    logs = ctx.client("logs")
    # The out-of-bounds probe goes unvalidated by the SDK, and a server error is not re-sent.
    raw = ctx.client(
        "logs",
        config=Config(
            parameter_validation=False, retries={"total_max_attempts": 2, "mode": "standard"}
        ),
    )
    group = ctx.unique_name("sim2real-qrtok-")
    stream = "s1"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _undo(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    now_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": now_ms + i, "message": m} for i, m in enumerate(LINES)],
    )
    qid = _finished_query(logs, group, now_ms // 1000 - 600, now_ms // 1000 + 600)

    first = logs.get_query_results(queryId=qid, maxItems=1)
    token = first.get("nextToken")
    assert token and len(token) <= TOKEN_MAX, (
        f"a one-row page carried a nextToken of length {len(token or '')}, want 1..{TOKEN_MAX}"
    )
    rest = logs.get_query_results(queryId=qid, nextToken=token)
    paged = sorted(_messages(first) + _messages(rest))
    assert paged == sorted(LINES), (
        f"the first page plus the page its token names held {paged!r}, want {sorted(LINES)!r}"
    )

    code, msg = _refusal(
        lambda: raw.get_query_results(queryId=qid, nextToken="t" * (TOKEN_MAX + 1))
    )
    expected = (
        "1 validation error detected: Value at 'nextToken' failed to satisfy constraint: "
        "Member must have length less than or equal to 1024"
    )
    assert (code, msg) == ("InvalidParameterException", expected), (
        f"a 1025-char nextToken gave {(code, msg)!r}, "
        f"want {('InvalidParameterException', expected)!r}"
    )

    again = logs.get_query_results(queryId=qid)
    assert _messages(again) == sorted(LINES), (
        f"after the refusal the query returned {_messages(again)!r}, want {sorted(LINES)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
