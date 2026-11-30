"""insights-stddev-by-key-is-population-deviation-per-group."""
from __future__ import annotations

import json
import math
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-stddev-by-key-is-population-deviation-per-group"
GROUP = "insights"
SERVICES = ["logs"]

_SAMPLES = {"alpha": [2, 4, 4, 4, 5, 5, 7, 9], "beta": [1, 3]}
_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_TERMINAL = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _finished(logs, group, query, window):
    """Start ``query`` over ``group`` and return the GetQueryResults answer once it is terminal."""
    qid = logs.start_query(
        logGroupName=group, startTime=window[0], endTime=window[1], queryString=query
    )["queryId"]
    assert _QUERY_ID.fullmatch(qid or ""), f"StartQuery returned queryId {qid!r}, not a UUID"
    deadline = time.monotonic() + 90
    while True:
        answer = logs.get_query_results(queryId=qid)
        if answer["status"] in _TERMINAL:
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{query!r} still {answer['status']!r} after 90 s")
        time.sleep(1)


def _rows(answer):
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in answer["results"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """stats stddev(v) by k returns, per key, the population standard deviation of that key's
    values (2 for alpha, 1 for beta, not the sample deviation), beside avg and count of the same rows.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqsd-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="numbers")

    first_ms = int(time.time() * 1000) - 60_000
    events = []
    for key, values in _SAMPLES.items():
        for v in values:
            events.append({"timestamp": first_ms + len(events) * 100, "message": json.dumps({"k": key, "v": v})})
    logs.put_log_events(logGroupName=group, logStreamName="numbers", logEvents=events)

    now_s = int(time.time())
    window = (now_s - 600, now_s + 120)
    query = "stats stddev(v) as sd, avg(v) as mean, count(v) as n by k | sort k asc"

    # Ingested events become queryable after a short indexing delay: re-run until every one counts.
    rows = []
    for _attempt in range(10):
        answer = _finished(logs, group, query, window)
        assert answer["status"] == "Complete", f"{query!r} ended {answer['status']!r}"
        rows = _rows(answer)
        if [r.get("n") for r in rows] == [str(len(v)) for v in _SAMPLES.values()]:
            break
        time.sleep(2 + _attempt)
    assert [r.get("k") for r in rows] == list(_SAMPLES), f"groups were {rows!r}, expected one row per key"

    for row, (key, values) in zip(rows, _SAMPLES.items()):
        mean = sum(values) / len(values)
        population = math.sqrt(sum((v - mean) ** 2 for v in values) / len(values))
        sample = math.sqrt(sum((v - mean) ** 2 for v in values) / (len(values) - 1))
        assert row["n"] == str(len(values)), f"{key}: count was {row['n']!r}, expected {len(values)}"
        assert abs(float(row["mean"]) - mean) < 1e-6, f"{key}: avg was {row['mean']!r}, expected {mean}"
        assert abs(float(row["sd"]) - population) < 1e-6, (
            f"{key}: stddev was {row['sd']!r}, expected the population deviation {population}"
            f" (the sample deviation would be {sample:.6f})"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
