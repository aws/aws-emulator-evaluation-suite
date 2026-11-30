"""insights-sortslast-by-group-follows-natural-sort-order."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "insights-sortslast-by-group-follows-natural-sort-order"
GROUP = "insights"
SERVICES = ["logs"]

_END_STATES = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}


def _answer(ctx, logs, group, bounds, text):
    """The completed query's rows as {field: value}, @ptr excluded."""
    left = ctx.time_left()
    budget_s = max(20.0, min(60.0, (left if left is not None else 240.0) * 0.25))
    qid = logs.start_query(logGroupName=group, startTime=bounds[0], endTime=bounds[1],
                           queryString=text)["queryId"]
    deadline = time.monotonic() + budget_s
    while True:
        reply = logs.get_query_results(queryId=qid)
        if reply["status"] in _END_STATES:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{text!r} not finished after {budget_s:.0f}s ({reply['status']!r})")
        time.sleep(1.0)
    assert reply["status"] == "Complete", f"{text!r} ended as {reply['status']!r}, expected 'Complete'"
    return [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in reply["results"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """stats sortsLast/sortsFirst by a field pick each group's last and first value in natural sort
    order: digit runs compare by length then value, and number values sort after all others.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Sort.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-insights-sortslast-")
    stream = ctx.unique_name("src-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: logs.delete_log_group(logGroupName=g))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    # "item10" sorts after "item9" (longer digit run), unlike a plain string comparison;
    # "7" is a number value and so sorts after "melon" and "apple".
    values = {
        "alpha": ["item9", "item10", "item2"],
        "beta": ["melon", "7", "apple"],
    }
    expected = {"alpha": ("item2", "item10"), "beta": ("apple", "7")}
    docs = [{"grp": g, "v": v} for g, vs in values.items() for v in vs]
    t0 = int(time.time() * 1000) - 60_000
    logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": t0 + i * 1000, "message": json.dumps(d)} for i, d in enumerate(docs)],
    )
    bounds = (t0 // 1000 - 300, int(time.time()) + 300)

    # Ingestion into Insights is asynchronous: re-count until every event is queryable.
    left = ctx.time_left()
    deadline = time.monotonic() + max(60.0, (left if left is not None else 240.0) * 0.5)
    while True:
        counted = _answer(ctx, logs, group, bounds, "stats count(*) as n")
        n = int(float(counted[0]["n"])) if counted else 0
        if n >= len(docs) or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert n == len(docs), f"expected {len(docs)} events visible to Insights, counted {n}"

    rows = _answer(ctx, logs, group, bounds,
                   "stats sortsFirst(v) as first, sortsLast(v) as last by grp | sort grp asc")
    got = {r.get("grp"): (r.get("first"), r.get("last")) for r in rows}
    assert got == expected, f"per-group (sortsFirst, sortsLast): expected {expected!r}, got {got!r}"

    # The same order drives the sort command, so the last row of an ascending sort agrees.
    for name, (_, last) in expected.items():
        ordered = _answer(ctx, logs, group, bounds, f"filter grp = '{name}' | fields v | sort v asc")
        seen = [r.get("v") for r in ordered]
        assert seen and seen[-1] == last, (
            f"group {name!r}: sort v asc should end with {last!r} like sortsLast, got {seen!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
