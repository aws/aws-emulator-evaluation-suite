"""insights-stats-earliest-by-key-spans-streams-and-skips-events-missing-the-field."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-stats-earliest-by-key-spans-streams-and-skips-events-missing-the-field"
GROUP = "insights"
SERVICES = ["logs"]

_TERMINAL = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _query_once(logs, group: str, text: str, budget_s: float) -> list[dict]:
    """Start ``text`` over the last half hour and return its rows when it completes."""
    now = int(time.time())
    qid = logs.start_query(
        logGroupName=group, startTime=now - 1800, endTime=now + 600, queryString=text
    )["queryId"]
    deadline = time.monotonic() + budget_s
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _TERMINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"query {text!r} still {got['status']!r} after {budget_s}s")
        time.sleep(1.0)
    assert got["status"] == "Complete", f"query {text!r} ended {got['status']!r}"
    return [{c["field"]: c["value"] for c in row} for row in got["results"]]


def _settled(ctx, logs, group: str, text: str, total: int) -> list[dict]:
    """Re-run ``text`` until its ``seen`` column adds up to ``total`` ingested events."""
    rows: list[dict] = []
    for _ in range(15):
        rows = _query_once(logs, group, text, min(90.0, ctx.time_left() or 90.0))
        if sum(int(r.get("seen", "0")) for r in rows) == total:
            return rows
        time.sleep(2.0)
    raise AssertionError(f"{total} events never became queryable; last rows {rows!r}")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """stats earliest(f) by key returns f from each key's oldest event across every stream of the
    group, taking the oldest event that carries f when the very first one does not.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-earliest-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )

    base = int(time.time() * 1000) - 240_000
    # Space-delimited lines parsed in the query; the oldest "east" line carries no code.
    streams = {
        "late-writer": [
            (0, "host=east msg=cold-start"),
            (5_000, "host=west code=7 msg=first-call"),
        ],
        "early-writer": [
            (15_000, "host=east code=41 msg=retry"),
            (25_000, "host=west code=12 msg=second-call"),
            (35_000, "host=east code=3 msg=done"),
        ],
    }
    # The stream holding the newer lines is written first.
    for name in ("early-writer", "late-writer"):
        logs.create_log_stream(logGroupName=group, logStreamName=name)
        put = logs.put_log_events(
            logGroupName=group,
            logStreamName=name,
            logEvents=[{"timestamp": base + off, "message": text} for off, text in streams[name]],
        )
        assert not put.get("rejectedLogEventsInfo"), f"{name}: refused {put['rejectedLogEventsInfo']!r}"

    query = (
        "parse @message /host=(?<host>\\S+)( code=(?<code>\\d+))? msg=(?<msg>\\S+)/"
        " | stats earliest(code) as first_code, earliest(msg) as first_msg,"
        " earliest(@logStream) as first_stream, count(*) as seen by host"
        " | sort host asc"
    )
    rows = _settled(ctx, logs, group, query, total=5)
    expected = [
        {"host": "east", "first_code": "41", "first_msg": "cold-start",
         "first_stream": "late-writer", "seen": "3"},
        {"host": "west", "first_code": "7", "first_msg": "first-call",
         "first_stream": "late-writer", "seen": "2"},
    ]
    assert rows == expected, f"earliest() by host returned {rows!r}, expected {expected!r}"

    # The opposite selector over the same rows picks the newest values, so the order is not fixed.
    newest = _query_once(
        logs, group,
        "parse @message /host=(?<host>\\S+)( code=(?<code>\\d+))? msg=(?<msg>\\S+)/"
        " | stats latest(code) as last_code by host | sort host asc",
        min(90.0, ctx.time_left() or 90.0),
    )
    assert newest == [{"host": "east", "last_code": "3"}, {"host": "west", "last_code": "12"}], (
        f"latest(code) by host returned {newest!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
