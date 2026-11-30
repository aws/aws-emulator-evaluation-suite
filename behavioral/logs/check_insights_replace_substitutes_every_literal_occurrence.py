"""insights-replace-substitutes-every-literal-occurrence."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-replace-substitutes-every-literal-occurrence"
GROUP = "insights"
SERVICES = ["logs"]

# Each planted event: (row key, value of the `p` field).
_EVENTS = [
    ("r1", "a/b/a/b"),
    ("r2", "zzz"),
    ("r3", "aaaa"),
    ("r4", "v1.2.3"),
]

# The documented result of replace() is a literal, non-overlapping, left-to-right substitution
# of every occurrence; it is computed here from the planted values.
_COLUMNS = {
    "every_a": ("'a'", "'x'", lambda s: s.replace("a", "x")),
    "pairs": ("'aa'", "'b'", lambda s: s.replace("aa", "b")),
    "dot": ("'.'", "'-'", lambda s: s.replace(".", "-")),
    "erase": ("'/'", "''", lambda s: s.replace("/", "")),
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _drop_group(logs, name: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _finished(logs, query_id: str, budget_s: float) -> dict:
    """GetQueryResults once the query leaves Scheduled/Running; raises past ``budget_s``."""
    stop = time.monotonic() + budget_s
    while True:
        got = logs.get_query_results(queryId=query_id)
        if got["status"] not in ("Scheduled", "Running"):
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"query stayed {got['status']!r} for {budget_s:.0f}s")
        time.sleep(1.0)


def _rows_by_key(ctx, logs, group: str, query: str, keys: set[str]) -> dict[str, dict]:
    """Re-run ``query`` until it returns one row per planted key: ingestion is eventual."""
    stop = time.monotonic() + max(90.0, min(200.0, _time_left(ctx) - 40.0))
    seen: dict[str, dict] = {}
    while True:
        now = int(time.time())
        qid = logs.start_query(
            logGroupName=group, startTime=now - 1800, endTime=now + 120, queryString=query
        )["queryId"]
        got = _finished(logs, qid, max(20.0, min(90.0, stop - time.monotonic())))
        assert got["status"] == "Complete", f"{query!r} ended {got['status']!r}, expected 'Complete'"
        seen = {}
        for row in got["results"]:
            cells = {c["field"]: c.get("value") for c in row if c["field"] != "@ptr"}
            seen[cells.get("k")] = cells
        if set(seen) == keys:
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{query!r} returned keys {sorted(map(str, seen))}, wanted {sorted(keys)}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """replace() swaps every literal occurrence of its search string, left to right without overlap,
    treats '.' as a plain character, deletes with an empty replacement and leaves unmatched values alone.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqrep-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName="events")

    start_ms = int(time.time() * 1000) - 30_000
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="events",
        logEvents=[
            {"timestamp": start_ms + i, "message": json.dumps({"k": key, "p": value})}
            for i, (key, value) in enumerate(_EVENTS)
        ],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"

    projection = ", ".join(
        f"replace(p, {search}, {repl}) as {name}" for name, (search, repl, _) in _COLUMNS.items()
    )
    query = f"fields k, p, {projection}"
    rows = _rows_by_key(ctx, logs, group, query, {k for k, _ in _EVENTS})

    for key, value in _EVENTS:
        row = rows[key]
        assert row.get("p") == value, f"row {key}: p came back {row.get('p')!r}, planted {value!r}"
        for name, (search, repl, apply) in _COLUMNS.items():
            want = apply(value)
            assert row.get(name) == want, (
                f"row {key}: replace(p, {search}, {repl}) on {value!r} gave {row.get(name)!r}, expected {want!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
