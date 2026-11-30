"""insights-pattern-diff-compares-current-period-with-preceding-one."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-pattern-diff-compares-current-period-with-preceding-one"
GROUP = "logs-insights"
SERVICES = ["logs"]

_PERIOD_S = 120
_WARM_BEFORE, _WARM_NOW = 3, 5
_LAG_BEFORE = 2
_DISK_NOW = 4
_TERMINAL = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _drop_group(logs, name):
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _await_query(ctx, logs, query_id, budget_s=120.0):
    """Poll GetQueryResults until the query reaches a terminal status."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, left - 30) if left else budget_s)
    while True:
        res = logs.get_query_results(queryId=query_id)
        if res["status"] in _TERMINAL:
            return res
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {res['status']!r} after {budget_s}s")
        time.sleep(1)


# Each planted message shape, keyed by its constant leading words.
_SHAPES = {
    "disk quota breached on volume ": "disk",
    "cache warmed for shard ": "warm",
    "replica lagging by ": "lag",
}


def _shape(pattern, planted):
    """The planted shape a pattern's text belongs to; the text must abstract the varying token."""
    hits = [label for prefix, label in _SHAPES.items() if pattern.startswith(prefix)]
    assert len(hits) == 1, f"pattern {pattern!r} matches no single planted shape"
    assert pattern not in planted, f"pattern {pattern!r} kept a per-event value verbatim"
    return hits[0]


def _rows(res):
    return [{f["field"]: f["value"] for f in row if f["field"] != "@ptr"} for row in res["results"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`pattern @message | diff` reports each pattern's event count in the queried period and in the
    equal-length period just before it; a pattern seen only now is NEW with no previous count, and one
    seen only before is MISSING with no current count.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Diff.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-diff-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_group(logs, group))
    stream = "periods"
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    created_ms = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"][0]["creationTime"]
    # The comparison period must lie after the group's creation, so both periods are placed after it.
    base_start = created_ms // 1000 + 30
    cur_start = base_start + _PERIOD_S
    cur_end = cur_start + _PERIOD_S

    events = []
    for i in range(_WARM_BEFORE):
        events.append({"timestamp": (base_start + 10 + i) * 1000,
                       "message": f"cache warmed for shard {i}"})
    for i in range(_LAG_BEFORE):
        events.append({"timestamp": (base_start + 20 + i) * 1000,
                       "message": f"replica lagging by {i + 7} seconds"})
    for i in range(_WARM_NOW):
        events.append({"timestamp": (cur_start + 10 + i) * 1000,
                       "message": f"cache warmed for shard {i}"})
    for i in range(_DISK_NOW):
        events.append({"timestamp": (cur_start + 20 + i) * 1000,
                       "message": f"disk quota breached on volume {i}"})
    logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=events)

    # Ingestion is eventually visible: wait until both periods are queryable in full.
    deadline = time.monotonic() + 150
    while True:
        qid = logs.start_query(logGroupNames=[group], startTime=base_start, endTime=cur_end,
                               queryString="stats count(*) as n")["queryId"]
        counted = _rows(_await_query(ctx, logs, qid))
        if counted == [{"n": str(len(events))}]:
            break
        assert time.monotonic() < deadline, f"planted {len(events)} events, query counts {counted!r}"
        time.sleep(2)

    qid = logs.start_query(logGroupNames=[group], startTime=cur_start, endTime=cur_end,
                           queryString="pattern @message | diff")["queryId"]
    res = _await_query(ctx, logs, qid)
    assert res["status"] == "Complete", f"diff query ended {res['status']!r}"
    rows = _rows(res)
    planted = {e["message"] for e in events}
    seen, texts = {}, {}
    for row in rows:
        now = json.loads(row["@timelinePattern"]) if row.get("@timelinePattern") else {}
        before = json.loads(row["@baselinePattern"]) if row.get("@baselinePattern") else {}
        text = now.get("pattern") or before.get("pattern") or ""
        key = _shape(text, planted)
        assert key not in seen, f"shape {key!r} reported twice in {rows!r}"
        texts[key] = text
        seen[key] = (row.get("@findingType"), row.get("@diffCount"),
                     now.get("sampleCount"), before.get("sampleCount"))
    want = {
        "disk": ("NEW", str(_DISK_NOW), str(_DISK_NOW), None),
        "warm": ("CHANGE_IN_COUNT", str(_WARM_NOW - _WARM_BEFORE),
                 str(_WARM_NOW), str(_WARM_BEFORE)),
        "lag": ("MISSING", str(-_LAG_BEFORE), None, str(_LAG_BEFORE)),
    }
    assert seen == want, (
        f"diff reported (findingType, diffCount, current, previous) per pattern {seen!r}, "
        f"expected {want!r}"
    )

    # The same window without `diff` sees only the current period's two patterns.
    qid = logs.start_query(logGroupNames=[group], startTime=cur_start, endTime=cur_end,
                           queryString="pattern @message")["queryId"]
    plain = _await_query(ctx, logs, qid)
    assert plain["status"] == "Complete", f"pattern query ended {plain['status']!r}"
    counts = {}
    for r in _rows(plain):
        key = _shape(r["@pattern"], planted)
        assert key not in counts, f"shape {key!r} reported twice by pattern alone"
        assert r["@pattern"] == texts[key], (
            f"pattern alone gave {r['@pattern']!r} where diff gave {texts[key]!r}"
        )
        counts[key] = r["@sampleCount"]
    assert counts == {"disk": str(_DISK_NOW), "warm": str(_WARM_NOW)}, (
        f"pattern over the current period gave {counts!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
