"""insights-stats-by-datefloor-buckets-events-by-period."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-stats-by-datefloor-buckets-events-by-period"
GROUP = "insights-grammar"
SERVICES = ["logs"]

# Offsets in seconds from a 5-minute boundary; 299 and 300 sit either side of a bucket edge.
_OFFSETS_S = [5, 50, 170, 299, 300, 420, 610]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _query_rows(logs, group: str, start_s: int, end_s: int, text: str, deadline: float) -> list:
    """Run one Insights query to Complete and return its rows as field->value dicts."""
    qid = logs.start_query(logGroupNames=[group], startTime=start_s, endTime=end_s,
                           queryString=text)["queryId"]
    while True:
        res = logs.get_query_results(queryId=qid)
        status = res["status"]
        if status == "Complete":
            return [{c["field"]: c["value"] for c in row} for row in res["results"]]
        assert status in ("Scheduled", "Running"), f"query {text!r} ended in status {status!r}"
        assert time.monotonic() < deadline, f"query {text!r} still {status!r} at the deadline"
        time.sleep(1)


def _epoch_ms(text: str) -> int:
    """An Insights timestamp value (UTC, ``YYYY-MM-DD HH:MM:SS.mmm``) as epoch milliseconds."""
    parsed = datetime.strptime(text, "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
    return int(parsed.timestamp() * 1000)


def _buckets(rows: list) -> dict:
    return {_epoch_ms(r["bucket"]): int(r["n"]) for r in rows}


def _expected(origin_ms: int, period_s: int) -> dict:
    want: dict = {}
    for off in _OFFSETS_S:
        key = origin_ms + (off // period_s) * period_s * 1000
        want[key] = want.get(key, 0) + 1
    return want


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """stats count(*) by datefloor(@timestamp, P) groups events into buckets that start at the
    bottom of each period P, for 5m and for its 1m neighbour over the same events.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-insights-datefloor-")
    stream = "ticks"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    now_ms = int(time.time() * 1000)
    five_min_ms = 300_000
    origin_ms = ((now_ms - 40 * 60_000) // five_min_ms) * five_min_ms
    events = [{"timestamp": origin_ms + off * 1000, "message": json.dumps({"seq": i})}
              for i, off in enumerate(_OFFSETS_S)]
    put = logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=events)
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"

    start_s, end_s = origin_ms // 1000 - 600, now_ms // 1000 + 60
    deadline = time.monotonic() + max(30.0, _time_left(ctx) - 60.0)

    # Insights indexes ingested events asynchronously: wait until every event is queryable.
    count = 0
    for attempt in range(10):
        rows = _query_rows(logs, group, start_s, end_s, "stats count(*) as n", deadline)
        count = int(rows[0]["n"]) if rows else 0
        if count == len(_OFFSETS_S) or time.monotonic() > deadline:
            break
        time.sleep(min(2 ** attempt, 10))
    assert count == len(_OFFSETS_S), f"only {count} of {len(_OFFSETS_S)} events became queryable"

    for period, period_s in (("5m", 300), ("1m", 60)):
        text = f"stats count(*) as n by datefloor(@timestamp, {period}) as bucket"
        got = _buckets(_query_rows(logs, group, start_s, end_s, text, deadline))
        want = _expected(origin_ms, period_s)
        assert got == want, (
            f"{text!r} returned buckets {sorted(got.items())!r}, expected {sorted(want.items())!r} "
            f"(offsets from the origin in ms: {sorted(k - origin_ms for k in got)!r})"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
