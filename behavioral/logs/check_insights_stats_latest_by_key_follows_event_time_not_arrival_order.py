"""insights-stats-latest-by-key-follows-event-time-not-arrival-order."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-stats-latest-by-key-follows-event-time-not-arrival-order"
GROUP = "insights"
SERVICES = ["logs"]

_DONE = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}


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


def _finished(logs, query_id: str, *, budget_s: float = 90.0) -> dict:
    """GetQueryResults once the query reaches a terminal status; raises when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        resp = logs.get_query_results(queryId=query_id)
        if resp["status"] in _DONE:
            return resp
        if time.monotonic() > deadline:
            raise AssertionError(f"query stayed {resp['status']!r} for {budget_s}s")
        time.sleep(1.0)


def _table(resp: dict) -> list[dict]:
    return [{c["field"]: c["value"] for c in row} for row in resp["results"]]


def _ask(ctx, logs, group: str, text: str, ready) -> list[dict]:
    """Rows of ``text`` once ``ready(rows)`` holds: ingestion is asynchronous."""
    rows: list[dict] = []
    for _ in range(15):
        now = int(time.time())
        qid = logs.start_query(
            logGroupName=group, startTime=now - 1800, endTime=now + 600, queryString=text
        )["queryId"]
        resp = _finished(logs, qid, budget_s=min(90.0, ctx.time_left() or 90.0))
        assert resp["status"] == "Complete", f"query ended {resp['status']!r}: {text!r}"
        rows = _table(resp)
        if ready(rows):
            return rows
        time.sleep(2.0)
    raise AssertionError(f"the query never saw every event; last rows {rows!r}")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """stats latest(f) by key returns f from each key's newest-timestamped event, even when that
    event was ingested first, and skips a newest event that lacks f.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-latest-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    stream = "s1"
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    t0 = int(time.time() * 1000) - 300_000
    # (offset ms, key, state, owner or None): "owner" is absent from each key's newest event.
    plan = [
        (0, "api", "warming", "ana"),
        (10_000, "db", "booting", "bo"),
        (20_000, "api", "ready", "cy"),
        (30_000, "db", "online", None),
        (40_000, "api", "draining", None),
    ]

    def _event(off, key, state, owner):
        doc = {"svc": key, "state": state}
        if owner is not None:
            doc["owner"] = owner
        return {"timestamp": t0 + off, "message": json.dumps(doc)}

    newer = [_event(*p) for p in plan if p[0] >= 30_000]
    older = [_event(*p) for p in plan if p[0] < 30_000]
    # The newest events land first, so arrival order is the reverse of event time.
    for batch in (newer, older):
        put = logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=batch)
        assert not put.get("rejectedLogEventsInfo"), f"events refused: {put['rejectedLogEventsInfo']!r}"

    rows = _ask(
        ctx, logs, group,
        "stats latest(state) as last_state, latest(owner) as last_owner, count(*) as n by svc"
        " | sort svc asc",
        lambda rs: sum(int(r.get("n", "0")) for r in rs) == len(plan),
    )
    want = [
        {"svc": "api", "last_state": "draining", "last_owner": "cy", "n": "3"},
        {"svc": "db", "last_state": "online", "last_owner": "bo", "n": "2"},
    ]
    assert rows == want, f"latest() by svc returned {rows!r}, expected {want!r}"

    # Control: the same events sorted by time agree on which event is newest per key.
    tail = _ask(
        ctx, logs, group,
        "fields svc, state | sort @timestamp desc | dedup svc",
        lambda rs: len(rs) == 2,
    )
    newest = sorted(({"svc": r["svc"], "state": r["state"]} for r in tail), key=lambda r: r["svc"])
    assert newest == [{"svc": "api", "state": "draining"}, {"svc": "db", "state": "online"}], (
        f"the newest event per svc by @timestamp was {newest!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
