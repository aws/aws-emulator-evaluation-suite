"""insights-sorts-first-over-a-prior-stats-count-orders-numerically."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-sorts-first-over-a-prior-stats-count-orders-numerically"
GROUP = "insights-query"
SERVICES = ["logs"]

_OVER = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _results(logs, request: dict, *, ceiling_s: float = 90.0) -> list[dict]:
    """Rows of a query that ran to Complete, each a field-to-value map; anything else fails."""
    qid = logs.start_query(**request)["queryId"]
    stop = time.monotonic() + ceiling_s
    while True:
        out = logs.get_query_results(queryId=qid)
        if out["status"] in _OVER:
            assert out["status"] == "Complete", f"{request['queryString']!r} ended {out!r}"
            return [{c["field"]: c["value"] for c in r} for r in out["results"]]
        assert time.monotonic() < stop, f"{request['queryString']!r} still {out['status']!r}"
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """sortsFirst/sortsLast in a second stats read the first stats' counts as numbers: of 2, 9, 10
    and 11 they answer 2 and 11, where a text order would answer 10 and 9.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Sort.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-sfcount-")
    stream = "calls"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _forget(name=group):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_forget)
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    per_service = {"orders": 2, "billing": 9, "search": 10, "profile": 11}
    names = [svc for svc, k in per_service.items() for _ in range(k)]
    start_ms = int(time.time() * 1000) - 80_000
    logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[
        {"timestamp": start_ms + i * 250, "message": json.dumps({"svc": svc, "ok": True})}
        for i, svc in enumerate(names)
    ])
    win = {"logGroupNames": [group], "startTime": start_ms // 1000 - 20,
           "endTime": start_ms // 1000 + 200}

    # The query engine sees new events after an ingestion delay; wait until all are counted.
    total = [{"events": str(len(names))}]
    pause, until = 1.0, time.monotonic() + 150
    while True:
        now_rows = _results(logs, {**win, "queryString": "stats count(*) as events"})
        if now_rows == total or time.monotonic() > until:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    assert now_rows == total, f"not every event became queryable: {now_rows!r}"

    per_svc = _results(logs, {**win, "queryString": "stats count(*) as n by svc"})
    assert {r.get("svc"): r.get("n") for r in per_svc} == {
        s: str(k) for s, k in per_service.items()}, f"per-service counts were {per_svc!r}"

    query = ("stats count(*) as n by svc "
             "| stats sortsFirst(n) as fewest, sortsLast(n) as most, count(*) as groups")
    rows = _results(logs, {**win, "queryString": query})
    counts = sorted(per_service.values())
    want = [{"fewest": str(counts[0]), "most": str(counts[-1]), "groups": str(len(counts))}]
    assert rows == want, f"{query!r} returned {rows!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
