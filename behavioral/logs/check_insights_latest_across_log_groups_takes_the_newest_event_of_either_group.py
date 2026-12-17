"""insights-latest-across-log-groups-takes-the-newest-event-of-either-group."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-latest-across-log-groups-takes-the-newest-event-of-either-group"
GROUP = "insights-grammar"
SERVICES = ["logs"]

_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """Run ``undo``; a failure other than the resource's own not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _table(logs, groups: list[str], window: tuple[int, int], text: str, budget_s: float) -> list[dict]:
    """The rows of ``text`` over ``groups`` once the query finishes, as field-to-value maps."""
    qid = logs.start_query(
        logGroupNames=groups, startTime=window[0], endTime=window[1], queryString=text
    )["queryId"]
    assert _QUERY_ID.fullmatch(qid), f"StartQuery returned queryId {qid!r}, expected a lowercase UUID"
    stop = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"query {text!r} was still {res['status']!r} after {budget_s:.0f}s")
        time.sleep(1)
    assert res["status"] == "Complete", f"query {text!r} finished as {res['status']!r}"
    return [{cell["field"]: cell["value"] for cell in row} for row in res["results"]]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """stats latest() over two log groups returns, per key, the value of the newest event in either
    group, and latest(@log) names the group that event came from; one group alone answers its own.
    """
    logs = ctx.client("logs")
    north = ctx.unique_name("sim2real-latest-n-")
    south = ctx.unique_name("sim2real-latest-s-")
    for name in (north, south):
        logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda n=name: logs.delete_log_group(logGroupName=n),
                                 "ResourceNotFoundException"))
        logs.create_log_stream(logGroupName=name, logStreamName="feed")

    now = int(time.time())
    t = now * 1000
    # pump-a's newest reading lives in south, valve-b's in north.
    planted = {
        north: [(t - 600_000, "pump-a", 11), (t - 400_000, "valve-b", 30), (t - 120_000, "valve-b", 47)],
        south: [(t - 500_000, "valve-b", 52), (t - 240_000, "pump-a", 26)],
    }
    for name, rows in planted.items():
        logs.put_log_events(
            logGroupName=name, logStreamName="feed",
            logEvents=[{"timestamp": ts, "message": json.dumps({"unit": u, "reading": r})}
                       for ts, u, r in rows],
        )
    window = (now - 1800, now + 600)
    both = [north, south]

    total = sum(len(v) for v in planted.values())
    stop = time.monotonic() + min(180.0, max(30.0, (ctx.time_left() or 240.0) - 60.0))
    while True:
        seen = _table(logs, both, window, "stats count(*) as n", 60.0)
        if seen and seen[0].get("n") == str(total):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{total} events never became queryable together; last count {seen!r}")
        time.sleep(2)

    merged = _table(
        logs, both, window,
        "stats latest(reading) as last, latest(@log) as src, count(*) as n by unit | sort unit asc", 60.0,
    )
    want = [
        {"unit": "pump-a", "last": "26", "src": f"{ctx.account}:{south}", "n": "2"},
        {"unit": "valve-b", "last": "47", "src": f"{ctx.account}:{north}", "n": "3"},
    ]
    assert merged == want, f"latest over both groups gave {merged!r}, expected {want!r}"

    alone = _table(logs, [south], window, "stats latest(reading) as last by unit | sort unit asc", 60.0)
    assert alone == [{"unit": "pump-a", "last": "26"}, {"unit": "valve-b", "last": "52"}], (
        f"latest over the south group alone gave {alone!r}"
    )

    newest = _table(logs, both, window, "stats latest(unit) as u, latest(@log) as src", 60.0)
    assert newest == [{"u": "valve-b", "src": f"{ctx.account}:{north}"}], (
        f"latest with no grouping gave {newest!r}; the newest event overall is valve-b in the north group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
