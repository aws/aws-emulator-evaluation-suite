"""insights-greatest-takes-row-maximum-over-numeric-operands."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-greatest-takes-row-maximum-over-numeric-operands"
GROUP = "insights-functions"
SERVICES = ["logs"]

# One JSON event per row; "c" is left out of r3 and "a" is text in r4 on purpose.
_EVENTS = [
    {"id": "r1", "a": 3, "b": -7.5, "c": 2},
    {"id": "r2", "a": -4, "b": -1, "c": -9},
    {"id": "r3", "a": 0.25, "b": 0.5},
    {"id": "r4", "a": "x", "b": 1, "c": 2},
    {"id": "r5", "a": 5, "b": 5, "c": 5},
]
_RUNNING = ("Scheduled", "Running")


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _gone_ok(undo):
    """Cleanup that treats only ResourceNotFoundException as already deleted."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _do


def _numbers(event, keys):
    return [event[k] for k in keys if isinstance(event.get(k), (int, float))]


def _collect(logs, qid, deadline):
    """Rows of a finished query as dicts without @ptr; raises if it is still running at deadline."""
    while True:
        resp = logs.get_query_results(queryId=qid)
        if resp["status"] not in _RUNNING:
            assert resp["status"] == "Complete", f"query {qid} ended {resp['status']!r}"
            return [{f["field"]: f["value"] for f in r if f["field"] != "@ptr"} for r in resp["results"]]
        if time.monotonic() > deadline:
            raise AssertionError(f"query {qid} still {resp['status']!r} at its deadline")
        time.sleep(1)


def _rows_once_ingested(ctx, logs, group, window, query, want_rows):
    """Re-run ``query`` until it returns ``want_rows`` rows: ingestion into Insights is asynchronous."""
    deadline = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 60))
    rows: list = []
    while True:
        qid = logs.start_query(logGroupNames=[group], startTime=window[0], endTime=window[1],
                               queryString=query)["queryId"]
        rows = _collect(logs, qid, deadline + 60)
        if len(rows) == want_rows:
            return rows
        if time.monotonic() > deadline:
            raise AssertionError(f"{query!r} returned {len(rows)} rows, never {want_rows}: {rows!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """greatest() returns each row's largest numeric operand, skipping absent and text operands and
    yielding no field when none is numeric; least() mirrors it and filter evaluates it per row.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lq-greatest-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="rows")
    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="rows", logEvents=[
        {"timestamp": now_ms - 90_000 + i * 1000, "message": json.dumps(e)}
        for i, e in enumerate(_EVENTS)])
    window = (now_ms // 1000 - 600, now_ms // 1000 + 60)
    by_id = {e["id"]: e for e in _EVENTS}

    rows = _rows_once_ingested(ctx, logs, group, window,
                               "fields id, greatest(a, b, c) as hi, least(a, b, c) as lo | sort id asc",
                               len(_EVENTS))
    for row in rows:
        nums = _numbers(by_id[row["id"]], "abc")
        assert float(row["hi"]) == max(nums), f"{row['id']}: greatest = {row['hi']!r}, expected {max(nums)!r}"
        assert float(row["lo"]) == min(nums), f"{row['id']}: least = {row['lo']!r}, expected {min(nums)!r}"

    # One operand: a text value has no maximum, so the field is absent; a literal fills it in.
    rows = _rows_once_ingested(ctx, logs, group, window,
                               "fields id, greatest(a) as only, greatest(a, 1) as floor1 | sort id asc",
                               len(_EVENTS))
    for row in rows:
        own = _numbers(by_id[row["id"]], "a")
        if own:
            assert float(row.get("only", "nan")) == own[0], f"{row['id']}: greatest(a) gave {row!r}"
        else:
            assert "only" not in row, f"{row['id']}: greatest of a text operand must be absent, got {row!r}"
        want = max(own + [1])
        assert float(row["floor1"]) == want, f"{row['id']}: greatest(a, 1) = {row['floor1']!r}, expected {want!r}"

    expected_ids = sorted(e["id"] for e in _EVENTS if max(_numbers(e, "abc")) > 1)
    rows = _rows_once_ingested(ctx, logs, group, window,
                               "filter greatest(a, b, c) > 1 | fields id | sort id asc", len(expected_ids))
    assert [r["id"] for r in rows] == expected_ids, (
        f"filter greatest(a, b, c) > 1 kept {[r['id'] for r in rows]!r}, expected {expected_ids!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
