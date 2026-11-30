"""insights-second-stats-aggregates-the-first-stats-rows."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-second-stats-aggregates-the-first-stats-rows"
GROUP = "logs-insights-grammar"
SERVICES = ["logs"]

# (svc, host, ms) per seeded event; the expected rows below are computed from this table.
_EVENTS = [
    ("api", "h1", 5), ("api", "h1", 7), ("api", "h2", 30),
    ("web", "h1", 4), ("web", "h3", 1), ("web", "h3", 2), ("web", "h3", 3), ("web", "h4", 10),
]
_TERMINAL = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}


def _drop_missing(undo):
    """Run ``undo``; a resource already gone is the only error that passes."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _rows(result):
    """Result rows as dicts, without the per-row ``@ptr`` handle."""
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in result["results"]]


def _query(logs, group, text, window, deadline):
    """Run ``text`` once over ``group`` and return its terminal GetQueryResults answer."""
    qid = logs.start_query(logGroupNames=[group], startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _TERMINAL:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"query {text!r} still {got['status']!r} at its deadline")
        time.sleep(1)


def _settled(logs, group, text, window, ready, deadline):
    """Re-run ``text`` until ``ready(rows)`` holds: freshly put events reach Insights after a lag."""
    for _ in range(10):
        got = _query(logs, group, text, window, deadline)
        assert got["status"] == "Complete", f"query {text!r} ended {got['status']!r}"
        rows = _rows(got)
        if ready(rows) or time.monotonic() > deadline:
            return rows
        time.sleep(2)
    return rows


def _by(rows, key):
    return {r.get(key): r for r in rows}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A second `stats` sees only the first one's output rows: max and count over per-host sums.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lq2stats-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_missing(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="s1")

    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="s1", logEvents=[
        {"timestamp": now_ms - 30_000 + i * 100, "message": json.dumps({"svc": s, "host": h, "ms": ms})}
        for i, (s, h, ms) in enumerate(_EVENTS)
    ])
    window = (now_ms // 1000 - 900, now_ms // 1000 + 300)
    left = ctx.time_left()
    deadline = time.monotonic() + (180 if left is None else max(30, min(180, left - 60)))

    sums: dict = {}
    for s, h, ms in _EVENTS:
        sums[(s, h)] = sums.get((s, h), 0) + ms
    want_first = {f"{s}/{h}": t for (s, h), t in sums.items()}
    want_second = {}
    for (s, _h), t in sums.items():
        peak, hosts = want_second.get(s, (0, 0))
        want_second[s] = (max(peak, t), hosts + 1)

    first = _settled(
        logs, group, "stats sum(ms) as total by svc, host", window,
        lambda rows: sum(float(r.get("total", 0)) for r in rows) == sum(m for *_x, m in _EVENTS),
        deadline)
    got_first = {f"{r.get('svc')}/{r.get('host')}": float(r.get("total", "nan")) for r in first}
    assert got_first == want_first, f"single stats rows were {first!r}; expected totals {want_first!r}"

    second = _settled(
        logs, group,
        "stats sum(ms) as total by svc, host | stats max(total) as peak, count(*) as hosts by svc",
        window,
        lambda rows: {r.get("svc"): (float(r.get("peak", "nan")), float(r.get("hosts", "nan"))) for r in rows}
        == want_second,
        deadline)
    assert len(second) == len(want_second), (
        f"the second stats returned {len(second)} rows {second!r}; expected one per svc {sorted(want_second)!r}"
    )
    keyed = _by(second, "svc")
    assert set(keyed) == set(want_second), f"second stats grouped svc values {sorted(keyed)!r}"
    for svc, (peak, hosts) in want_second.items():
        row = keyed[svc]
        assert set(row) == {"svc", "peak", "hosts"}, (
            f"row for {svc!r} carries fields {sorted(row)!r}; only the second stats' fields are expected"
        )
        assert float(row["peak"]) == peak, f"{svc!r} peak was {row['peak']!r}; the largest host sum is {peak}"
        assert float(row["hosts"]) == hosts, (
            f"{svc!r} hosts was {row['hosts']!r}; the first stats emitted {hosts} rows for it"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
