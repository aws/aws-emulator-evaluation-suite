"""insights-pct-returns-percentiles-of-seeded-values."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-pct-returns-percentiles-of-seeded-values"
GROUP = "insights"
SERVICES = ["logs"]

# Twenty latencies 10, 20, ... 200, written out of order so no result can follow arrival order.
_VALUES = [10 * ((7 * i) % 20 + 1) for i in range(20)]


def _remove(fn, *gone):
    """Cleanup callable: the resource's not-found codes pass, any other failure raises."""

    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


def _complete(logs, qid, budget_s=90.0):
    """Rows of ``qid`` as dicts after it reaches a terminal status, which must be Complete."""
    stop = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            assert res["status"] == "Complete", f"query ended {res['status']!r}, not Complete"
            return [{f["field"]: f["value"] for f in row} for row in res["results"]]
        if time.monotonic() > stop:
            raise AssertionError(f"query still {res['status']!r} after {budget_s}s")
        time.sleep(1.0)


def _nearest_rank(values, percent):
    """The value at or below which ``percent`` of ``values`` fall (nearest-rank percentile)."""
    ordered = sorted(values)
    rank = max(1, -(-percent * len(ordered) // 100))
    return ordered[rank - 1]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """stats pct(field, p) returns, for each p, the seeded value at that percentile of the field,
    computed over every matching event and independent of the order the events were written.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-pctvalues-")
    tag = ctx.unique_name("lat")
    assert sorted(_VALUES) == list(range(10, 201, 10)), f"seed values are not a permutation: {_VALUES!r}"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_remove(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="api")
    stamp = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName="api",
        logEvents=[
            {"timestamp": stamp + i, "message": json.dumps({"batch": tag, "ms": v})}
            for i, v in enumerate(_VALUES)
        ],
    )
    start, end = stamp // 1000 - 300, stamp // 1000 + 300

    percents = (25, 50, 90, 100)
    query = (
        f"filter batch = '{tag}' | stats "
        + ", ".join(f"pct(ms, {p}) as p{p}" for p in percents)
        + ", count(*) as n"
    )
    rows = []
    for attempt in range(10):
        qid = logs.start_query(logGroupName=group, startTime=start, endTime=end, queryString=query)["queryId"]
        rows = _complete(logs, qid)
        if rows and rows[0].get("n") == str(len(_VALUES)):
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))  # poll-interval: backs off from 2 s while events land
    want = {f"p{p}": str(_nearest_rank(_VALUES, p)) for p in percents}
    want["n"] = str(len(_VALUES))
    assert rows == [want], f"pct() over the seeded latencies gave {rows!r}, expected [{want!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
