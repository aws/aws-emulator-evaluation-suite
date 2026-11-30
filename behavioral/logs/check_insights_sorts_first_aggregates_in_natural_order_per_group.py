"""insights-sorts-first-aggregates-in-natural-order-per-group."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-sorts-first-aggregates-in-natural-order-per-group"
GROUP = "insights-functions"
SERVICES = ["logs"]

# Written oldest first, so the earliest value of each bucket is never the one that sorts first.
_BUCKETS = {
    "num": [10, 9, 100],
    "word": ["item10", "item9", "item2"],
    "mixed": ["7", "beta", "12"],
}
_RUNNING = ("Scheduled", "Running")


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


def _natural_key(value):
    """The documented ascending order: non-numbers first, digit runs by length then value."""
    text = str(value)
    if re.fullmatch(r"\d+", text):
        return (1, (len(text), int(text)))
    chunks = tuple((0, (len(c), int(c))) if c.isdigit() else (1, tuple(map(ord, c)))
                   for c in re.findall(r"\d+|\D+", text))
    return (0, chunks)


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


def _settled(ctx, logs, group, window, query, ready):
    """Re-run ``query`` until ``ready(rows)``: events reach Insights asynchronously."""
    deadline = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 60))
    while True:
        qid = logs.start_query(logGroupNames=[group], startTime=window[0], endTime=window[1],
                               queryString=query)["queryId"]
        rows = _collect(logs, qid, deadline + 60)
        if ready(rows):
            return rows
        if time.monotonic() > deadline:
            raise AssertionError(f"{query!r} never settled; last rows {rows!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """stats sortsFirst/sortsLast by a field pick, per group, the value the documented natural sort
    puts first and last (9 before 10, item2 before item10, text before numbers), not the earliest.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Sort.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lq-sortsfirst-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="vals")
    now_ms = int(time.time() * 1000)
    events = [{"k": k, "v": v} for k, vals in _BUCKETS.items() for v in vals]
    logs.put_log_events(logGroupName=group, logStreamName="vals", logEvents=[
        {"timestamp": now_ms - 120_000 + i * 1000, "message": json.dumps(e)}
        for i, e in enumerate(events)])
    window = (now_ms // 1000 - 600, now_ms // 1000 + 60)

    query = ("stats sortsFirst(v) as first_v, sortsLast(v) as last_v, earliest(v) as early_v, "
             "count(*) as n by k | sort k asc")
    rows = _settled(ctx, logs, group, window, query,
                    lambda r: sum(int(x.get("n", 0)) for x in r) == len(events))
    got = {r["k"]: r for r in rows}
    assert sorted(got) == sorted(_BUCKETS), f"groups returned {sorted(got)!r}, expected {sorted(_BUCKETS)!r}"
    for k, vals in _BUCKETS.items():
        ordered = sorted((str(v) for v in vals), key=_natural_key)
        row = got[k]
        assert row.get("first_v") == ordered[0], f"{k}: sortsFirst = {row.get('first_v')!r}, expected {ordered[0]!r}"
        assert row.get("last_v") == ordered[-1], f"{k}: sortsLast = {row.get('last_v')!r}, expected {ordered[-1]!r}"
        assert row.get("early_v") == str(vals[0]), f"{k}: earliest = {row.get('early_v')!r}, expected {vals[0]!r}"
        assert row["first_v"] != row["early_v"], f"{k}: sortsFirst returned the earliest value {row!r}"

    # Without `by`, the whole set is one group and its first value is the overall natural minimum.
    every = sorted((str(e["v"]) for e in events), key=_natural_key)
    rows = _settled(ctx, logs, group, window, "stats sortsFirst(v) as first_v, count(*) as n",
                    lambda r: len(r) == 1 and int(r[0].get("n", 0)) == len(events))
    assert rows[0].get("first_v") == every[0], (
        f"ungrouped sortsFirst = {rows[0].get('first_v')!r}, expected {every[0]!r} of {every!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
