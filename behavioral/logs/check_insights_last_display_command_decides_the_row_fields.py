"""insights-last-display-command-decides-the-row-fields."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-last-display-command-decides-the-row-fields"
GROUP = "insights"
SERVICES = ["logs"]

_DONE = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
_ORDERS = [
    {"order": "o-1", "sku": "kettle", "qty": 2},
    {"order": "o-2", "sku": "toaster", "qty": 1},
    {"order": "o-3", "sku": "blender", "qty": 4},
]
_PIPE = "fields order, sku, qty | sort order asc"


def _gone_ok(undo, *absent_codes: str):
    """Wrap a delete so only the resource's own absent codes are tolerated; anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _finish(logs, query_id: str, *, budget_s: float = 90.0) -> dict:
    """GetQueryResults until the query leaves Scheduled/Running; raises if it never does."""
    stop = time.monotonic() + budget_s
    while True:
        out = logs.get_query_results(queryId=query_id)
        if out["status"] in _DONE:
            return out
        if time.monotonic() > stop:
            raise AssertionError(f"query stayed {out['status']!r} for {budget_s}s")
        time.sleep(1.0)


def _table(logs, query: str, window: dict) -> list[dict]:
    """Rows of ``query`` without @ptr, re-run until every seeded event is visible."""
    stop = time.monotonic() + 150.0
    while True:
        qid = logs.start_query(queryString=query, **window)["queryId"]
        out = _finish(logs, qid)
        assert out["status"] == "Complete", f"{query!r} ended {out['status']!r}, expected 'Complete'"
        rows = [{f["field"]: f["value"] for f in r if f["field"] != "@ptr"} for r in out["results"]]
        if len(rows) >= len(_ORDERS) or time.monotonic() > stop:
            return rows
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With two `display` commands in one query, only the fields of the final one appear in the
    rows; a single `display` of the other field shows that field alone.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Display.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqdisp-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _gone_ok(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="orders")
    base_ms = int(time.time() * 1000) - 90_000
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="orders",
        logEvents=[{"timestamp": base_ms + i, "message": json.dumps(o)} for i, o in enumerate(_ORDERS)],
    )
    assert not put.get("rejectedLogEventsInfo"), (
        f"PutLogEvents rejected events: {put['rejectedLogEventsInfo']!r}"
    )
    now_s = int(time.time())
    window = {"logGroupNames": [group], "startTime": now_s - 900, "endTime": now_s + 60}

    last_wins = _table(logs, f"{_PIPE} | display order | display sku, qty", window)
    want = [{"sku": o["sku"], "qty": str(o["qty"])} for o in _ORDERS]
    assert last_wins == want, (
        f"two display commands gave rows {last_wins!r}; expected only the final one's fields {want!r}"
    )

    first_only = _table(logs, f"{_PIPE} | display order", window)
    want_first = [{"order": o["order"]} for o in _ORDERS]
    assert first_only == want_first, (
        f"a single 'display order' gave rows {first_only!r}; expected {want_first!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
