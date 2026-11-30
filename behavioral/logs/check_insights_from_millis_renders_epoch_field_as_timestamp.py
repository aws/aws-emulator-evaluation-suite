"""insights-from-millis-renders-epoch-field-as-timestamp."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-from-millis-renders-epoch-field-as-timestamp"
GROUP = "insights-functions"
SERVICES = ["logs"]

_RUNNING = ("Scheduled", "Running")
_DAY_MS = 86_400_000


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


def _shown(epoch_ms: int) -> str:
    """How a timestamp result is displayed: UTC, millisecond precision."""
    at = datetime.datetime.fromtimestamp(epoch_ms // 1000, datetime.timezone.utc)
    return f"{at:%Y-%m-%d %H:%M:%S}.{epoch_ms % 1000:03d}"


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


def _settled(ctx, logs, group, window, query, want_rows):
    """Re-run ``query`` until it returns ``want_rows`` rows: events reach Insights asynchronously."""
    deadline = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 60))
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
    """fromMillis() turns a numeric epoch-millisecond field into a timestamp shown in UTC to the
    millisecond, which datefloor truncates and toMillis reverses; a text field yields none.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lq-frommillis-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="epochs")
    now_ms = int(time.time() * 1000)
    epochs = {
        "e1": now_ms - 3 * _DAY_MS - 4_321,
        "e2": now_ms - 3_600_000 + 7,
        "e3": now_ms + _DAY_MS + 450,
    }
    events = [{"id": k, "t": v} for k, v in epochs.items()] + [{"id": "e4", "t": "later"}]
    logs.put_log_events(logGroupName=group, logStreamName="epochs", logEvents=[
        {"timestamp": now_ms - 90_000 + i * 1000, "message": json.dumps(e)}
        for i, e in enumerate(events)])
    window = (now_ms // 1000 - 600, now_ms // 1000 + 60)

    rows = _settled(ctx, logs, group, window,
                    "fields id, fromMillis(t) as ts, datefloor(fromMillis(t), 1d) as day, "
                    "toMillis(fromMillis(t)) as back | sort id asc", len(events))
    ids = [r.get("id") for r in rows]
    assert ids == ["e1", "e2", "e3", "e4"], f"rows must be one per event, sorted by id; got ids {ids!r}"
    assert rows[3] == {"id": "e4"}, f"fromMillis of a text field must yield no field: {rows[3]!r}"
    for row in rows[:3]:
        epoch = epochs[row["id"]]
        assert row.get("ts") == _shown(epoch), f"{row['id']}: fromMillis = {row.get('ts')!r}, expected {_shown(epoch)!r}"
        assert float(row.get("back", "nan")) == float(epoch), (
            f"{row['id']}: toMillis(fromMillis(t)) = {row.get('back')!r}, expected {epoch}"
        )
        floor = epoch - epoch % _DAY_MS
        assert row.get("day") == _shown(floor), (
            f"{row['id']}: datefloor = {row.get('day')!r}, expected {_shown(floor)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
