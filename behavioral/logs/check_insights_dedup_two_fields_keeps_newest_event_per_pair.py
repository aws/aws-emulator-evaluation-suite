"""insights-dedup-two-fields-keeps-newest-event-per-pair."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-dedup-two-fields-keeps-newest-event-per-pair"
GROUP = "insights"
SERVICES = ["logs"]

_DONE = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}


def _drop(undo, *gone):
    """Cleanup that raises unless ``undo`` succeeds or answers one of the ``gone`` codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return go


def _spend(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(20.0, min(want, left - 40.0))


def _table(logs, query: str, group: str, span, budget: float):
    """Rows of a finished query as field->value dicts, without @ptr."""
    qid = logs.start_query(logGroupName=group, startTime=span[0], endTime=span[1], queryString=query)["queryId"]
    stop = time.monotonic() + budget
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _DONE:
            break
        assert time.monotonic() < stop, f"{query!r} was {res['status']!r} after {budget:.0f}s"
        time.sleep(1)
    assert res["status"] == "Complete", f"{query!r} finished {res['status']!r}"
    return [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in res["results"]]


def _settled(logs, query: str, group: str, span, want, budget: float):
    """The query's rows once they equal ``want`` or the budget runs out."""
    until = time.monotonic() + budget
    while True:
        rows = _table(logs, query, group, span, budget)
        if rows == want or time.monotonic() >= until:
            break
        time.sleep(2)  # ingested events become queryable shortly after the put
    return rows


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """dedup over two fields with no sort keeps the newest event of each distinct pair, in the
    default @timestamp descending order, and keeps every event missing either field.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Dedup.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqdd2-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="sessions")
    t0 = int(time.time() * 1000) - 120_000
    # (seq, zone, tier); seq rises with the timestamp. seq 7 and 8 carry no tier, seq 9 and 10
    # no zone but the same tier, and seq 11 neither field.
    sessions = [
        (1, "east", "gold"), (2, "east", "silver"), (3, "west", "gold"), (4, "east", "gold"),
        (5, "west", "gold"), (6, "east", "silver"), (7, "east", None), (8, "east", None),
        (9, None, "gold"), (10, None, "gold"), (11, None, None),
    ]

    def present(seq, zone, tier):
        """The event's fields with the absent ones left out."""
        return {k: v for k, v in (("seq", seq), ("zone", zone), ("tier", tier)) if v is not None}

    events = [{"timestamp": t0 + s[0] * 1_000, "message": json.dumps(present(*s))} for s in sessions]
    put = logs.put_log_events(logGroupName=group, logStreamName="sessions", logEvents=events)
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"
    now = int(time.time())
    span = (now - 900, now + 60)
    budget = _spend(ctx, 120.0)

    def row(seq, zone, tier):
        return {k: str(v) for k, v in present(seq, zone, tier).items()}

    # Every event, newest first: this proves all of them are queryable before dedup is graded.
    everything = "fields seq, zone, tier"
    full = [row(*s) for s in reversed(sessions)]
    rows = _settled(logs, everything, group, span, full, budget)
    assert rows == full, f"{everything!r} returned {rows!r}, expected every event newest first {full!r}"

    pair = "fields seq, zone, tier | dedup zone, tier"
    kept = [row(11, None, None), row(10, None, "gold"), row(9, None, "gold"), row(8, "east", None),
            row(7, "east", None), row(6, "east", "silver"), row(5, "west", "gold"), row(4, "east", "gold")]
    rows = _settled(logs, pair, group, span, kept, budget)
    assert rows == kept, f"{pair!r} returned {rows!r}, expected the newest event per (zone, tier) {kept!r}"

    # One field collapses the pairs that differ only in tier; events without a zone all stay.
    single = "fields seq, zone, tier | dedup zone"
    by_zone = [row(11, None, None), row(10, None, "gold"), row(9, None, "gold"),
               row(8, "east", None), row(5, "west", "gold")]
    rows = _settled(logs, single, group, span, by_zone, budget)
    assert rows == by_zone, f"{single!r} returned {rows!r}, expected the newest event per zone {by_zone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
