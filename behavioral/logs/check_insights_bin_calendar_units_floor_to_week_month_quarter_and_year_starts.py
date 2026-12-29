"""insights-bin-calendar-units-floor-to-week-month-quarter-and-year-starts."""
from __future__ import annotations

import json
import time
from collections import Counter
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-bin-calendar-units-floor-to-week-month-quarter-and-year-starts"
GROUP = "insights-query"
SERVICES = ["logs"]

_STOPPED = frozenset({"Complete", "Failed", "Cancelled", "Timeout", "Unknown"})
_DAY_MS = 86_400_000
# Event ages in days: within PutLogEvents' 14-day window, spread over several calendar weeks.
_AGES_DAYS = (13.2, 10.6, 8.1, 6.4, 3.3, 1.7, 0.1)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _finished_rows(logs, span: dict, text: str, budget_s: float = 90.0) -> list[dict]:
    """Run ``text`` to its end and return its rows with the @ptr column dropped."""
    qid = logs.start_query(queryString=text, **span)["queryId"]
    assert isinstance(qid, str) and qid, f"StartQuery returned query id {qid!r}"
    end = time.monotonic() + budget_s
    while True:
        out = logs.get_query_results(queryId=qid)
        if out["status"] in _STOPPED:
            break
        assert time.monotonic() < end, f"{text!r} was still {out['status']!r}"
        time.sleep(1.0)
    assert out["status"] == "Complete", f"{text!r} stopped as {out['status']!r}"
    return [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in out["results"]]


def _floor(ms: int, unit: str) -> str:
    """The UTC start of the calendar week (Sunday), month, quarter or year holding ``ms``."""
    day = datetime.fromtimestamp(ms / 1000, tz=timezone.utc).date()
    if unit == "w":
        day = day - timedelta(days=(day.weekday() + 1) % 7)
    elif unit == "mo":
        day = day.replace(day=1)
    elif unit == "q":
        day = day.replace(month=(day.month - 1) // 3 * 3 + 1, day=1)
    else:
        day = day.replace(month=1, day=1)
    return day.strftime("%Y-%m-%d 00:00:00.000")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """stats by bin(1w), bin(1mo), bin(1q) and bin(1y) key each event to the UTC start of its
    calendar week (Sunday), month, quarter and year, with one row per non-empty period.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-bincal-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="ticks")

    now_ms = int(time.time() * 1000)
    stamps = sorted(now_ms - int(age * _DAY_MS) for age in _AGES_DAYS)
    # One batch may not span more than 24 hours, so each event goes in its own request.
    for i, ms in enumerate(stamps):
        logs.put_log_events(logGroupName=group, logStreamName="ticks",
                            logEvents=[{"timestamp": ms, "message": json.dumps({"tick": i})}])
    span = {"logGroupNames": [group], "startTime": stamps[0] // 1000 - 60,
            "endTime": now_ms // 1000 + 120}

    # Ingested events reach the query engine after a short delay; poll the count to settle.
    full = [{"n": str(len(stamps))}]
    nap = 2.0
    for _ in range(20):
        counted = _finished_rows(logs, span, "stats count(*) as n")
        left = ctx.time_left()
        left = 300.0 if left is None else left
        if counted == full or left < 150:
            break
        time.sleep(nap)
        nap = min(nap * 1.5, 8.0)
    assert counted == full, f"query engine counted {counted!r}, wanted {full!r}"

    for unit in ("w", "mo", "q", "y"):
        text = f"stats count(*) as n by bin(1{unit}) as period"
        rows = _finished_rows(logs, span, text)
        got = {r.get("period"): r.get("n") for r in rows}
        assert len(got) == len(rows), f"{text!r} repeated a period: {rows!r}"
        want = {k: str(v) for k, v in Counter(_floor(ms, unit) for ms in stamps).items()}
        assert got == want, f"{text!r} gave {got!r}, expected period starts {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
