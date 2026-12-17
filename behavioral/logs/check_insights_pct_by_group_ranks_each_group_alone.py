"""insights-pct-by-group-ranks-each-group-alone."""
from __future__ import annotations

import json
import math
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-pct-by-group-ranks-each-group-alone"
GROUP = "insights"
SERVICES = ["logs"]

# Latencies per service; None is an event that carries no latency field at all.
_SEED = {
    "cart": [70, 10, 50, 30, 90],
    "search": [400, 100, None, 300, 200],
}
_PERCENTS = (25, 50, 90)


def _teardown(undo, *absent_codes):
    """Cleanup that raises on any failure other than ``absent_codes``."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _rows(logs, qid, budget_s=90.0):
    """Completed query rows as field->value maps, @ptr removed."""
    deadline = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            assert res["status"] == "Complete", f"query ended {res['status']!r}, not Complete"
            return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in res["results"]]
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {res['status']!r} after {budget_s}s")
        time.sleep(1)


def _rank_value(values, percent):
    """The nearest-rank percentile: the ceil(p/100 * n)-th smallest value."""
    ordered = sorted(values)
    return ordered[max(1, math.ceil(percent / 100 * len(ordered))) - 1]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """stats pct(field, p) ... by key ranks each key's own values, so groups of the same size give
    different percentiles, and an event without the field adds nothing to its group's ranking.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-pct-by-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="latency")

    events = []
    for svc, values in _SEED.items():
        for v in values:
            body = {"svc": svc} if v is None else {"svc": svc, "ms": v}
            events.append(json.dumps(body))
    now_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group, logStreamName="latency",
        logEvents=[{"timestamp": now_ms + i, "message": m} for i, m in enumerate(events)],
    )
    window = {"logGroupName": group, "startTime": now_ms // 1000 - 300, "endTime": now_ms // 1000 + 300}

    pcts = ", ".join(f"pct(ms, {p}) as p{p}" for p in _PERCENTS)
    query = f"stats {pcts}, count(*) as seen by svc"
    expected = []
    for svc, values in sorted(_SEED.items()):
        present = [v for v in values if v is not None]
        row = {"svc": svc, "seen": str(len(values))}
        row.update({f"p{p}": str(_rank_value(present, p)) for p in _PERCENTS})
        expected.append(row)

    # Seeded events are counted once every one is queryable; the per-group count says when.
    for _ in range(20):
        rows = sorted(_rows(logs, logs.start_query(queryString=query, **window)["queryId"]),
                      key=lambda r: r.get("svc", ""))
        if [r.get("seen") for r in rows] == [e["seen"] for e in expected]:
            break
        time.sleep(2)
    assert rows == expected, f"pct by svc gave {rows!r}, expected {expected!r}"
    assert rows[0]["p50"] != rows[1]["p50"], f"both groups share a median {rows!r}; ranking was not per group"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
