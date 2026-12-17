"""insights-stats-stddev-is-population-and-count-of-a-field-skips-events-without-it."""
from __future__ import annotations

import json
import math
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-stats-stddev-is-population-and-count-of-a-field-skips-events-without-it"
GROUP = "query-grammar"
SERVICES = ["logs"]

_LATENCIES = [3, 1, 9, 7, 4, 5]
# Every event carries a latency; all but the last also name a node.
_NODES = ["n-a", "n-b", "n-a", "n-c", "n-b", None]
_QUERY = (
    "stats min(lat) as lo, max(lat) as hi, stddev(lat) as sd, variance(lat) as var, "
    "count_distinct(node) as nodes, count(node) as named, count(*) as total"
)
_DONE = {"Complete", "Failed", "Cancelled", "Timeout"}


def _delete_if_present(undo):
    """A teardown where only ResourceNotFoundException counts as already deleted."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return go


def _rows(logs, group: str, bounds: tuple[int, int], text: str) -> list[dict]:
    """The rows a completed stats query returns."""
    qid = logs.start_query(logGroupName=group, startTime=bounds[0], endTime=bounds[1], queryString=text)["queryId"]
    stop = time.monotonic() + 120
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _DONE:
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{text!r} was still {res['status']!r} after 120 s")
        time.sleep(1)
    assert res["status"] == "Complete", f"{text!r} ended {res['status']!r}"
    return [{c["field"]: c["value"] for c in r} for r in res["results"]]


def _single_row(logs, group: str, bounds: tuple[int, int], text: str) -> dict:
    """The one aggregate row a completed stats query returns."""
    rows = _rows(logs, group, bounds, text)
    assert len(rows) == 1, f"{text!r} returned {len(rows)} rows, expected one aggregate row: {rows!r}"
    return rows[0]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """stats stddev is the population standard deviation (the root of variance), min and max are the
    extremes, and count(field) and count_distinct(field) count only events that carry the field.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqstddev-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_delete_if_present(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="nodes")

    events = []
    first = int(time.time() * 1000) - 25_000
    for i, (lat, node) in enumerate(zip(_LATENCIES, _NODES)):
        body = {"lat": lat} if node is None else {"lat": lat, "node": node}
        events.append({"timestamp": first + i, "message": json.dumps(body)})
    logs.put_log_events(logGroupName=group, logStreamName="nodes", logEvents=events)
    bounds = (int(time.time()) - 600, int(time.time()) + 300)

    # Ingestion is eventually consistent; aggregate only once every event is visible.
    last = None
    for _ in range(20):
        last = _rows(logs, group, bounds, "stats count(*) as total")
        if last == [{"total": str(len(events))}]:
            break
        time.sleep(2)
    else:
        raise AssertionError(f"Insights never counted {len(events)} events; last answer {last!r}")

    row = _single_row(logs, group, bounds, _QUERY)
    mean = sum(_LATENCIES) / len(_LATENCIES)
    population_var = sum((x - mean) ** 2 for x in _LATENCIES) / len(_LATENCIES)
    sample_sd = math.sqrt(sum((x - mean) ** 2 for x in _LATENCIES) / (len(_LATENCIES) - 1))

    assert (row.get("lo"), row.get("hi")) == (str(min(_LATENCIES)), str(max(_LATENCIES))), (
        f"min/max returned {row.get('lo')!r}/{row.get('hi')!r}, expected {min(_LATENCIES)}/{max(_LATENCIES)}"
    )
    sd, var = float(row["sd"]), float(row["var"])
    assert abs(var - population_var) < 1e-3, f"variance(lat) was {var!r}, population variance is {population_var!r}"
    assert abs(sd - math.sqrt(population_var)) < 1e-3, (
        f"stddev(lat) was {sd!r}, expected the population value {math.sqrt(population_var)!r} "
        f"(the sample value would be {sample_sd!r})"
    )
    named = sum(1 for n in _NODES if n is not None)
    distinct = len({n for n in _NODES if n is not None})
    assert (row.get("named"), row.get("nodes"), row.get("total")) == (str(named), str(distinct), str(len(events))), (
        f"count(node)/count_distinct(node)/count(*) returned {row.get('named')!r}/{row.get('nodes')!r}/"
        f"{row.get('total')!r}, expected {named}/{distinct}/{len(events)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
