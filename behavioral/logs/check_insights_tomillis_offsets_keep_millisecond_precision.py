"""insights-tomillis-offsets-keep-millisecond-precision."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "insights-tomillis-offsets-keep-millisecond-precision"
GROUP = "insights"
SERVICES = ["logs"]

_STOPPED = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}


def _select(ctx, logs, group, span, text):
    """Rows the query returns once it stops, as dicts keyed by field name (no @ptr)."""
    left = ctx.time_left()
    budget_s = max(20.0, min(60.0, (left if left is not None else 240.0) * 0.25))
    qid = logs.start_query(logGroupName=group, startTime=span[0], endTime=span[1],
                           queryString=text)["queryId"]
    deadline = time.monotonic() + budget_s
    while True:
        out = logs.get_query_results(queryId=qid)
        if out["status"] in _STOPPED:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"query {text!r} had not stopped after {budget_s:.0f}s: {out['status']!r}")
        time.sleep(1.0)
    assert out["status"] == "Complete", f"query {text!r} stopped as {out['status']!r}"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in out["results"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """toMillis(@timestamp) is each event's exact epoch millisecond: arithmetic on it, a sort by
    it and min/max over it in stats all return the ingested millisecond offsets.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-insights-millis-")
    stream = ctx.unique_name("src-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: logs.delete_log_group(logGroupName=g))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    # Odd millisecond offsets from a base read off the live clock, so a target that rounds to
    # seconds or answers from a fixed recording returns different numbers.
    t0 = int(time.time() * 1000) - 90_000
    offsets = [0, 1_250, 2_501, 3_777, 5_003]
    logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": t0 + off, "message": json.dumps({"seq": i})}
                   for i, off in enumerate(offsets)],
    )
    span = (t0 // 1000 - 300, int(time.time()) + 300)

    # Ingestion into Insights is asynchronous: re-count until every event is queryable.
    left = ctx.time_left()
    deadline = time.monotonic() + max(60.0, (left if left is not None else 240.0) * 0.5)
    while True:
        counted = _select(ctx, logs, group, span, "stats count(*) as n")
        n = int(float(counted[0]["n"])) if counted else 0
        if n >= len(offsets) or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert n == len(offsets), f"expected {len(offsets)} events visible to Insights, counted {n}"

    rows = _select(ctx, logs, group, span, f"fields seq, toMillis(@timestamp) - {t0} as off | sort off desc")
    got = [(int(r["seq"]), int(float(r["off"]))) for r in rows]
    want = sorted(enumerate(offsets), key=lambda p: p[1], reverse=True)
    assert got == want, f"(seq, toMillis(@timestamp) - base) sorted desc: expected {want!r}, got {got!r}"

    rows = _select(ctx, logs, group, span,
                   f"stats min(toMillis(@timestamp)) - {t0} as lo, max(toMillis(@timestamp)) - {t0} as hi")
    pair = (int(float(rows[0]["lo"])), int(float(rows[0]["hi"]))) if rows else None
    assert pair == (min(offsets), max(offsets)), (
        f"min/max of toMillis(@timestamp) - base: expected {(min(offsets), max(offsets))!r}, got {pair!r}"
    )

    # The millisecond value round-trips through fromMillis back to the same instant.
    rows = _select(ctx, logs, group, span,
                   f"fields seq, toMillis(fromMillis(toMillis(@timestamp) + 1)) - {t0} as next | sort seq asc")
    got = [int(float(r["next"])) for r in rows]
    assert got == [off + 1 for off in offsets], (
        f"toMillis(fromMillis(toMillis(@timestamp) + 1)) - base: expected {[o + 1 for o in offsets]!r}, got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
