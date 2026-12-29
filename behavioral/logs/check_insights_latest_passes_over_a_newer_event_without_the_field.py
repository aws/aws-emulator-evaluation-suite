"""insights-latest-passes-over-a-newer-event-without-the-field."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-latest-passes-over-a-newer-event-without-the-field"
GROUP = "insights-grammar"
SERVICES = ["logs"]

_DONE = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rows(logs, ctx, group: str, window: tuple[int, int], text: str) -> list[dict]:
    """Rows of a completed Insights query over ``group``, each as a field-to-value dict."""
    qid = logs.start_query(
        logGroupName=group, startTime=window[0], endTime=window[1], queryString=text
    )["queryId"]
    assert isinstance(qid, str) and re.fullmatch(r"[!-~]{1,256}", qid), (
        f"StartQuery returned a query id of type {type(qid).__name__}, length {len(str(qid))}"
    )
    deadline = time.monotonic() + max(10.0, min(120.0, (ctx.time_left() or 300.0) - 60.0))
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _DONE:
            break
        assert time.monotonic() < deadline, f"query {text!r} still {res['status']!r} at its deadline"
        time.sleep(1)
    assert res["status"] == "Complete", f"query {text!r} ended {res['status']!r}"
    return [{f["field"]: f["value"] for f in row} for row in res["results"]]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """stats latest(f) by key answers f from the newest event that carries f, so a key whose newest
    event lacks f still yields the value of its next newest event, across streams.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-latest-gap-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    for stream in ("east", "west"):
        logs.create_log_stream(logGroupName=group, logStreamName=stream)

    t0 = (int(time.time()) - 600) * 1000
    # (stream, seconds after t0, event): pump's newest event has no level; valve's newest is in west.
    planted = [
        ("east", 0, {"unit": "pump", "level": "low"}),
        ("east", 20, {"unit": "pump", "level": "mid"}),
        ("west", 40, {"unit": "pump"}),
        ("east", 60, {"unit": "pump", "note": "idle"}),
        ("east", 10, {"unit": "valve", "level": "shut"}),
        ("west", 50, {"unit": "valve", "level": "open"}),
        ("east", 30, {"unit": "fan"}),
    ]
    for stream in ("east", "west"):
        batch = sorted(
            ({"timestamp": t0 + off * 1000, "message": json.dumps(ev)}
             for s, off, ev in planted if s == stream),
            key=lambda e: e["timestamp"],
        )
        logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=batch)
    window = (t0 // 1000 - 60, int(time.time()) + 60)

    deadline = time.monotonic() + max(10.0, min(180.0, (ctx.time_left() or 300.0) - 90.0))
    while True:
        seen = _rows(logs, ctx, group, window, "stats count(*) as n")
        if seen and seen[0].get("n") == str(len(planted)):
            break
        assert time.monotonic() < deadline, f"only {seen!r} of {len(planted)} events became queryable"
        time.sleep(2)

    got = _rows(logs, ctx, group, window,
                "filter isPresent(unit) | stats latest(level) as last, count(*) as n by unit"
                " | sort unit asc")
    by_unit = {r.get("unit"): (r.get("last"), r.get("n")) for r in got}
    want = {"fan": (None, "1"), "pump": ("mid", "4"), "valve": ("open", "2")}
    assert by_unit == want, f"latest(level) by unit gave {by_unit!r}, expected {want!r}"

    note = _rows(logs, ctx, group, window, "stats latest(note) as last_note, latest(unit) as u")
    assert note == [{"last_note": "idle", "u": "pump"}], (
        f"latest over the whole group gave {note!r}, expected the 60 s pump event's note and unit"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
