"""insights-stddev-of-expressions-and-a-second-stats-stage."""
from __future__ import annotations

import json
import math
import statistics
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-stddev-of-expressions-and-a-second-stats-stage"
GROUP = "insights-query"
SERVICES = ["logs"]

_FINISHED = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
_READINGS = [("north", 3), ("north", 5), ("north", 13), ("south", 2), ("south", 2),
             ("west", 9), ("west", 1), ("west", 20)]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rows(logs, window: dict, text: str, budget_s: float = 90.0) -> list[dict]:
    """Start ``text`` over ``window``, wait for it to finish, and return its rows without @ptr."""
    qid = logs.start_query(queryString=text, **window)["queryId"]
    assert isinstance(qid, str) and qid, f"StartQuery gave query id {qid!r}"
    give_up = time.monotonic() + budget_s
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _FINISHED:
            break
        assert time.monotonic() < give_up, f"{text!r} still {got['status']!r} after {budget_s}s"
        time.sleep(1.0)
    assert got["status"] == "Complete", f"{text!r} ended {got['status']!r}"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in got["results"]]


def _close(reported: str, expected: float) -> bool:
    """Insights prints aggregates to about five significant digits."""
    return math.isclose(float(reported), expected, rel_tol=1e-3, abs_tol=1e-6)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """stddev() of an arithmetic operand scales with a factor and ignores an offset, and a second
    stats stage takes the population deviation of the first stage's per-key sums.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-sdexpr-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="readings")

    first_ms = int(time.time() * 1000) - 120_000
    logs.put_log_events(logGroupName=group, logStreamName="readings", logEvents=[
        {"timestamp": first_ms + i * 500, "message": json.dumps({"k": k, "v": v})}
        for i, (k, v) in enumerate(_READINGS)
    ])
    window = {"logGroupNames": [group], "startTime": first_ms // 1000 - 30,
              "endTime": first_ms // 1000 + 300}

    # Written events become queryable after a short ingestion delay.
    want = [{"n": str(len(_READINGS))}]
    pause = 2.0
    for _ in range(20):
        seen = _rows(logs, window, "stats count(*) as n")
        left = ctx.time_left()
        left = 300.0 if left is None else left
        if seen == want or left < 120:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    assert seen == want, f"the query engine counted {seen!r}, expected {want!r}"

    values = [v for _, v in _READINGS]
    base = statistics.pstdev(values)
    text = "stats stddev(v) as plain, stddev(v * 10) as scaled, stddev(v + 100) as shifted"
    got = _rows(logs, window, text)
    assert len(got) == 1 and set(got[0]) == {"plain", "scaled", "shifted"}, f"{text!r} gave {got!r}"
    row = got[0]
    assert _close(row["plain"], base), f"stddev(v) = {row['plain']!r}, population {base!r}"
    assert _close(row["scaled"], 10 * base), (
        f"stddev(v * 10) = {row['scaled']!r}, expected ten times {base!r}")
    assert _close(row["shifted"], base), (
        f"stddev(v + 100) = {row['shifted']!r}, expected the unshifted {base!r}")

    totals: dict[str, int] = {}
    for k, v in _READINGS:
        totals[k] = totals.get(k, 0) + v
    population = statistics.pstdev(totals.values())
    sample = statistics.stdev(totals.values())
    staged = "stats sum(v) as total by k | stats stddev(total) as spread"
    got = _rows(logs, window, staged)
    assert len(got) == 1 and set(got[0]) == {"spread"}, f"{staged!r} gave {got!r}"
    assert _close(got[0]["spread"], population), (
        f"stddev over per-key sums {sorted(totals.items())!r} = {got[0]['spread']!r}; "
        f"population {population!r}, sample {sample!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
