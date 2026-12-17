"""insights-earliest-per-bin-bucket-skips-events-without-the-field."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-earliest-per-bin-bucket-skips-events-without-the-field"
GROUP = "insights-grammar"
SERVICES = ["logs"]

_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """Run ``undo``; a failure other than the resource's own not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _answer(logs, group: str, window: tuple[int, int], text: str, budget_s: float) -> list[dict]:
    """Field-to-value rows of ``text`` over ``group`` once the query reaches a final status."""
    qid = logs.start_query(
        logGroupName=group, startTime=window[0], endTime=window[1], queryString=text
    )["queryId"]
    assert _QUERY_ID.fullmatch(qid), f"StartQuery returned queryId {qid!r}, expected a lowercase UUID"
    stop = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{text!r} still {res['status']!r} after {budget_s:.0f}s")
        time.sleep(1)
    assert res["status"] == "Complete", f"{text!r} ended {res['status']!r}"
    return [{c["field"]: c["value"] for c in row} for row in res["results"]]


def _slot(ms: int) -> str:
    """A bin() group label as Logs Insights renders it: UTC, millisecond precision."""
    at = datetime.datetime.fromtimestamp(ms / 1000, tz=datetime.timezone.utc)
    return at.strftime("%Y-%m-%d %H:%M:%S.") + f"{ms % 1000:03d}"


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """stats earliest(f) by bin(5m) returns, per five-minute bucket, f from that bucket's oldest event
    carrying f, across streams and regardless of the order the events were written in.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-earliest-bin-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    for stream in ("later", "sooner"):
        logs.create_log_stream(logGroupName=group, logStreamName=stream)

    now = int(time.time())
    base = (now - 1500) // 300 * 300 * 1000  # a five-minute boundary inside the query window
    five = 300_000
    # Written first: each bucket's later events, and the second bucket's oldest event, which has no stage.
    later = [
        (base + 45_000, {"stage": "load"}),
        (base + 200_000, {"stage": "load-retry"}),
        (base + five + 15_000, {"shard": 3}),
        (base + five + 60_000, {"stage": "sort"}),
        (base + 2 * five + 250_000, {"stage": "ship-final"}),
    ]
    sooner = [
        (base + 5_000, {"stage": "fetch"}),
        (base + five + 120_000, {"stage": "sort-merge"}),
        (base + 2 * five + 30_000, {"stage": "ship"}),
    ]
    for stream, rows in (("later", later), ("sooner", sooner)):
        logs.put_log_events(
            logGroupName=group, logStreamName=stream,
            logEvents=[{"timestamp": ts, "message": json.dumps(body)} for ts, body in rows],
        )
    window = (now - 1800, now + 600)

    total = len(later) + len(sooner)
    stop = time.monotonic() + min(180.0, max(30.0, (ctx.time_left() or 240.0) - 60.0))
    while True:
        seen = _answer(logs, group, window, "stats count(*) as n", 60.0)
        if seen and seen[0].get("n") == str(total):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{total} events never became queryable; last count {seen!r}")
        time.sleep(2)

    rows = _answer(
        logs, group, window,
        "stats earliest(stage) as first_stage, count(*) as n by bin(5m) as slot | sort slot asc", 60.0,
    )
    want = [
        {"slot": _slot(base), "first_stage": "fetch", "n": "3"},
        {"slot": _slot(base + five), "first_stage": "sort", "n": "3"},
        {"slot": _slot(base + 2 * five), "first_stage": "ship", "n": "2"},
    ]
    assert rows == want, f"earliest per bucket gave {rows!r}, expected {want!r}"

    # The bucket-wide count includes the event without a stage; counting the field excludes it.
    present = _answer(logs, group, window, "stats count(stage) as k by bin(5m) as slot | sort slot asc", 60.0)
    assert [r["k"] for r in present] == ["3", "2", "2"], f"count(stage) per bucket was {present!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
