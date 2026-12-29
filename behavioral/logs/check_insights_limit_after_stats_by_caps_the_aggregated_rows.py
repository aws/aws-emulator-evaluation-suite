"""insights-limit-after-stats-by-caps-the-aggregated-rows."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-limit-after-stats-by-caps-the-aggregated-rows"
GROUP = "logs-insights"
SERVICES = ["logs"]

_QID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_DONE = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
# Events per region: every count differs, so a sort by count has one order.
_PER_REGION = {"amber": 6, "basalt": 1, "cobalt": 4, "dune": 2, "ember": 5}


def _gone_ok(undo):
    """Run ``undo``; only the log group's not-found code means it is already gone."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _start(logs, **request):
    """StartQuery's queryId, checked against its documented UUID form where it is read."""
    qid = logs.start_query(**request)["queryId"]
    assert _QID.fullmatch(qid), f"StartQuery returned queryId {qid!r}, not a UUID"
    return qid


def _finish(ctx, logs, qid):
    """GetQueryResults once the query is terminal; a wait that runs out raises."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    stop = time.monotonic() + max(10.0, min(120.0, left - 30))
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _DONE:
            return got
        assert time.monotonic() < stop, f"query still {got['status']!r} when the wait ran out"
        time.sleep(1)


def _buckets(ctx, logs, window, query):
    """(region, count) rows of ``query`` in the order returned."""
    got = _finish(ctx, logs, _start(logs, queryString=query, **window))
    assert got["status"] == "Complete", f"{query!r} ended {got['status']!r}"
    out = []
    for row in got["results"]:
        cells = {c["field"]: c["value"] for c in row}
        out.append((cells.get("region"), int(cells.get("hits", "-1"))))
    return out


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`limit` after `stats ... by` and `sort` caps the aggregated rows, not the events: the
    query returns the top buckets with their full counts, and the same query without `limit`
    returns every bucket.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Limit.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-slim-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _gone_ok(lambda: logs.delete_log_group(logGroupName=g)))
    logs.create_log_stream(logGroupName=group, logStreamName="s")
    now_ms = int(time.time() * 1000)
    events = [f"served region={r} n={i}" for r, n in _PER_REGION.items() for i in range(n)]
    logs.put_log_events(logGroupName=group, logStreamName="s", logEvents=[
        {"timestamp": now_ms + i, "message": m} for i, m in enumerate(events)])
    window = dict(logGroupNames=[group], startTime=now_ms // 1000 - 300, endTime=now_ms // 1000 + 300)

    head = ("parse @message 'region=* n=*' as region, n "
            "| stats count(*) as hits by region | sort hits desc")
    ranked = sorted(_PER_REGION.items(), key=lambda kv: -kv[1])

    # The neighbour without limit: every bucket. Ingested events become visible eventually.
    left = ctx.time_left()
    left = 900.0 if left is None else left
    stop = time.monotonic() + max(10.0, min(180.0, left - 120))
    while True:
        every = _buckets(ctx, logs, window, head)
        if every == ranked:
            break
        assert time.monotonic() < stop, f"{head!r} returned {every!r}, want {ranked!r}"
        time.sleep(2)

    top = _buckets(ctx, logs, window, f"{head} | limit 2")
    assert top == ranked[:2], f"limit 2 after stats returned {top!r}, want the top buckets {ranked[:2]!r}"

    # A limit above the bucket count leaves every bucket, so limit counts buckets, not events.
    roomy = _buckets(ctx, logs, window, f"{head} | limit {len(_PER_REGION) + 1}")
    assert roomy == ranked, f"limit {len(_PER_REGION) + 1} after stats returned {roomy!r}, want {ranked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
