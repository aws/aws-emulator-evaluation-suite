"""logsquery-nested-json-filter-sort-dedup-then-absent-key-empty."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from behavioral_harness import tags

CHECK = "logsquery-nested-json-filter-sort-dedup-then-absent-key-empty"
GROUP = 'insights'
SERVICES = ['logs']

_TERMINAL = ("Complete", "Failed", "Cancelled", "Timeout")


def _insights_ts(ms: int) -> str:
    """An epoch-milliseconds timestamp in the UTC 'YYYY-MM-DD HH:MM:SS.mmm' form Insights returns."""
    whole = datetime.fromtimestamp(ms // 1000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    return f"{whole}.{ms % 1000:03d}"


def _row_map(row):
    return {f["field"]: f["value"] for f in row}


def _run_query(svc, group, query, start_s, end_s, *, timeout_s=90, interval_s=1.5):
    qid = svc.start_query(
        logGroupNames=[group], startTime=start_s, endTime=end_s, queryString=query
    )["queryId"]
    deadline = time.monotonic() + timeout_s
    while True:
        resp = svc.get_query_results(queryId=qid)
        if resp["status"] in _TERMINAL:
            return resp
        if time.monotonic() > deadline:
            raise AssertionError(f"query {qid} ({query!r}) still {resp['status']!r} after {timeout_s}s")
        time.sleep(interval_s)


def _await_rows(svc, group, query, start_s, end_s, *, expect, budget_s=180):
    """Retries the start+poll cycle until exactly ``expect`` rows are visible: ingestion into
    a brand-new log group is eventually consistent, so this waits for the content to arrive
    and never asserts how long that took."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        resp = _run_query(svc, group, query, start_s, end_s)
        if resp["status"] == "Complete" and len(resp["results"]) == expect:
            return resp
        last = resp
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{query!r} never settled on {expect} row(s) within {budget_s}s; last={last!r}"
            )
        time.sleep(4.0)


def _delete_log_group(svc, group) -> None:
    """Delete the log group; only its own not-found code is tolerated."""
    try:
        svc.delete_log_group(logGroupName=group)
    except svc.exceptions.ResourceNotFoundException:
        return


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A query that filters, sorts and dedups on fields auto-discovered from nested JSON
    (with no `parse`) returns the surviving rows in exact descending-timestamp order, and
    filtering on a nested key no event carries completes empty rather than erroring.
    """
    svc = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-parcel-")
    stream = ctx.unique_name("sim2real-behav-stream-")
    parcel = ctx.unique_name("sim2real-behav-parcel-")
    other_parcel = ctx.unique_name("sim2real-behav-parcel-other-")

    svc.create_log_group(logGroupName=group, tags={"Sim2RealOwner": "behavioral-suite"})
    ctx.on_cleanup(lambda: _delete_log_group(svc, group))
    svc.create_log_stream(logGroupName=group, logStreamName=stream)

    def _event(ts, parcel_id, stage, note):
        return {
            "timestamp": ts,
            "message": json.dumps({"shipment": {"id": parcel_id, "stage": stage}, "note": note}),
        }

    base = int(time.time() * 1000)
    dispatched_note = "left the depot on schedule"
    delayed_note = "held at the sorting center"

    events = [
        _event(base - 5000, parcel, "DISPATCHED", dispatched_note),
        # Same @message text as the row above, at an earlier timestamp: proves dedup collapses
        # on @message alone, not on the (@timestamp, @message) pair.
        _event(base - 3000, parcel, "DISPATCHED", dispatched_note),
        _event(base - 2000, parcel, "IN_TRANSIT", "scanned at the regional hub"),
        _event(base - 1000, other_parcel, "DISPATCHED", "left a different depot"),
        _event(base, parcel, "DISPATCHED", delayed_note),
    ]
    svc.put_log_events(logGroupName=group, logStreamName=stream, logEvents=events)

    start_s, end_s = base // 1000 - 60, base // 1000 + 60
    query = (
        f"filter shipment.id = '{parcel}'"
        " | filter shipment.stage = 'DISPATCHED'"
        " | fields @timestamp, @message"
        " | sort @timestamp desc"
        " | dedup @message"
    )
    res = _await_rows(svc, group, query, start_s, end_s, expect=2)
    rows = [_row_map(r) for r in res["results"]]

    # Sorted descending, dedup keeps the first row of each @message: base, then base - 3000.
    got_ts = [r["@timestamp"] for r in rows]
    want_ts = [_insights_ts(base), _insights_ts(base - 3000)]
    assert got_ts == want_ts, f"rows must carry @timestamp {want_ts!r} in that order, got {got_ts!r}"
    assert json.loads(rows[0]["@message"])["note"] == delayed_note, rows[0]
    assert json.loads(rows[1]["@message"])["note"] == dispatched_note, rows[1]
    assert float(res["statistics"]["recordsMatched"]) == 3.0, (
        "the 3 events on the dispatched parcel's matching stage (including the duplicate note) "
        f"must all be scanned before dedup collapses one away: {res['statistics']!r}"
    )

    absent_key_query = (
        f"filter shipment.id = '{parcel}'"
        " | filter shipment.carrier = 'anycarrier'"
        " | fields @timestamp"
    )
    absent = _run_query(svc, group, absent_key_query, start_s, end_s)
    assert absent["status"] == "Complete", (
        f"filtering on a nested key no event carries must complete, got {absent['status']!r}"
    )
    assert absent["results"] == [], (
        f"a nested key no event carries must match nothing, got {absent['results']!r}"
    )
    assert float(absent["statistics"]["recordsMatched"]) == 0.0, (
        f"recordsMatched must be 0 for a nested key no event carries, got {absent['statistics']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
