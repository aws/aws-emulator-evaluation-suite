"""insights-display-of-a-computed-alias-shows-its-value-alone."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-display-of-a-computed-alias-shows-its-value-alone"
GROUP = "insights"
SERVICES = ["logs"]

# Planted events: (order number, units, warehouse).
_ORDERS = [(1, 3, "dub"), (2, 7, "pdx"), (3, 12, "iad")]
_QUERY = "fields units * 4 as packs, site | sort order asc | display packs, site"
_FINISHED = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _undo_unless_gone(undo, *gone_codes: str):
    """Cleanup that calls ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _settled(logs, query_id: str, ctx) -> dict:
    """GetQueryResults until the query reaches a final status; raises if it never does."""
    left = ctx.time_left()
    limit = 90.0 if left is None else max(5.0, min(90.0, left - 60.0))
    stop = time.monotonic() + limit
    while True:
        answer = logs.get_query_results(queryId=query_id)
        if answer["status"] in _FINISHED:
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"query stayed {answer['status']!r} for {limit:.0f}s")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`display` of an alias that `fields` computed shows the computed value per event, and only
    the displayed fields appear: neither the source field nor the sort key is in the rows.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Display.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqdal-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _undo_unless_gone(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="orders")
    first_ms = int(time.time() * 1000) - 90_000
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="orders",
        logEvents=[
            {"timestamp": first_ms + i, "message": json.dumps({"order": o, "units": u, "site": s})}
            for i, (o, u, s) in enumerate(_ORDERS)
        ],
    )
    assert not put.get("rejectedLogEventsInfo"), f"PutLogEvents rejected events: {put['rejectedLogEventsInfo']!r}"

    expected = [{"packs": str(u * 4), "site": s} for _, u, s in _ORDERS]
    now = int(time.time())
    rows: list[dict] = []
    for _ in range(10):
        qid = logs.start_query(
            logGroupNames=[group], startTime=now - 900, endTime=now + 600, queryString=_QUERY
        )["queryId"]
        answer = _settled(logs, qid, ctx)
        assert answer["status"] == "Complete", f"{_QUERY!r} ended {answer['status']!r}"
        rows = [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in answer["results"]]
        if len(rows) == len(_ORDERS):
            break
        time.sleep(2.0)
    assert rows == expected, f"{_QUERY!r} returned {rows!r}; expected {expected!r}"
    extra = sorted({f for r in rows for f in r} - {"packs", "site"})
    assert extra == [], f"fields outside the display list appeared in the rows: {extra!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
