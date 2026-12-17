"""insights-filter-boolean-grouping-and-not-in-select-hand-evaluated-events."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-filter-boolean-grouping-and-not-in-select-hand-evaluated-events"
GROUP = "insights-query"
SERVICES = ["logs"]

# Eight orders spread over three tiers, two regions and a range of latencies.
_ORDERS = [
    {"oid": f"o{n}", "tier": tier, "region": region, "ms": 50 * n}
    for n, (tier, region) in enumerate(
        [("gold", "west"), ("silver", "east"), ("bronze", "west"), ("gold", "east"),
         ("silver", "west"), ("bronze", "east"), ("gold", "west"), ("silver", "east")],
        start=1,
    )
]

# Each filter beside the predicate that selects the same orders by hand.
_FILTERS = {
    'filter tier not in ["gold", "silver"]':
        lambda o: o["tier"] not in ("gold", "silver"),
    "filter ms >= 200 and ms < 350":
        lambda o: 200 <= o["ms"] < 350,
    'filter tier = "gold" or tier = "bronze" and region = "east"':
        lambda o: o["tier"] == "gold" or (o["tier"] == "bronze" and o["region"] == "east"),
    'filter (tier = "gold" or tier = "bronze") and region = "east"':
        lambda o: o["tier"] in ("gold", "bronze") and o["region"] == "east",
    'filter not (region = "west") and tier != "silver"':
        lambda o: o["region"] != "west" and o["tier"] != "silver",
}


def _gone_is_fine(undo):
    """Run a delete; only ResourceNotFoundException counts as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return call


def _settle(logs, query_id: str, budget_s: float = 90.0) -> dict:
    """GetQueryResults until the query reaches a terminal status."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = logs.get_query_results(queryId=query_id)
        if answer["status"] not in ("Scheduled", "Running"):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {answer['status']!r} after {budget_s}s")
        time.sleep(1)


def _order_ids(logs, group: str, window: tuple[int, int], text: str) -> list[str]:
    """The `oid` of every row ``text`` returns, in the query's own sort order."""
    qid = logs.start_query(
        logGroupName=group, startTime=window[0], endTime=window[1], queryString=text
    )["queryId"]
    answer = _settle(logs, qid)
    assert answer["status"] == "Complete", f"{text!r} ended {answer['status']!r}, expected 'Complete'"
    return [f["value"] for row in answer["results"] for f in row if f["field"] == "oid"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Insights `filter` combines `not in`, `>=`/`<`, `and`, `or`, `not` and parentheses with
    `and` binding tighter than `or`, so each query selects exactly the hand-evaluated orders.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Filter.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-fbool-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_is_fine(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="orders")

    now_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName="orders",
        logEvents=[
            {"timestamp": now_ms - 60_000 + i, "message": json.dumps(o)}
            for i, o in enumerate(_ORDERS)
        ],
    )
    window = (now_ms // 1000 - 900, now_ms // 1000 + 300)
    every = sorted(o["oid"] for o in _ORDERS)

    # Ingested events become queryable after a short delay: re-run until all eight are visible.
    deadline = time.monotonic() + 180
    while True:
        seen = _order_ids(logs, group, window, "fields oid | sort oid asc")
        if seen == every:
            break
        assert time.monotonic() < deadline, f"after 180s the group returns orders {seen!r}, want {every!r}"
        time.sleep(2)

    for text, keep in _FILTERS.items():
        want = sorted(o["oid"] for o in _ORDERS if keep(o))
        got = _order_ids(logs, group, window, f"{text} | fields oid | sort oid asc")
        assert got == want, f"{text!r} selected {got!r}; evaluating it by hand selects {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
