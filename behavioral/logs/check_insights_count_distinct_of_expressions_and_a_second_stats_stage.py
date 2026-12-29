"""insights-count-distinct-of-expressions-and-a-second-stats-stage."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-count-distinct-of-expressions-and-a-second-stats-stage"
GROUP = "insights-query"
SERVICES = ["logs"]

_TERMINAL = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
_SHIPMENTS = [("red", 4), ("red", 9), ("red", 4), ("blue", 5), ("blue", 6), ("green", 7),
              ("green", 7), ("green", 8), ("green", 12), ("amber", 3), ("amber", 11)]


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


def _query(logs, scope: dict, text: str, budget_s: float = 90.0) -> list[dict]:
    """The rows ``text`` produced once complete, each a field->value dict without @ptr."""
    started = logs.start_query(queryString=text, **scope)
    qid = started["queryId"]
    assert isinstance(qid, str) and qid, f"StartQuery answered {started!r}"
    limit = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _TERMINAL:
            break
        assert time.monotonic() < limit, f"{text!r} not finished: {res['status']!r}"
        time.sleep(1.0)
    assert res["status"] == "Complete", f"{text!r} finished as {res['status']!r}"
    return [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in res["results"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """count_distinct() counts the distinct results of an arithmetic operand, and in a second stats
    stage counts the distinct values of the first stage's per-key counts.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-cdexpr-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda name=group: logs.delete_log_group(logGroupName=name),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="shipments")

    at_ms = int(time.time() * 1000) - 90_000
    logs.put_log_events(logGroupName=group, logStreamName="shipments", logEvents=[
        {"timestamp": at_ms + i * 400, "message": json.dumps({"lane": lane, "qty": qty})}
        for i, (lane, qty) in enumerate(_SHIPMENTS)
    ])
    scope = {"logGroupNames": [group], "startTime": at_ms // 1000 - 30,
             "endTime": at_ms // 1000 + 300}

    # Events are searchable only after ingestion settles; poll the total until it matches.
    expected_total = [{"total": str(len(_SHIPMENTS))}]
    wait = 2.0
    for _ in range(20):
        total = _query(logs, scope, "stats count(*) as total")
        remaining = ctx.time_left()
        remaining = 300.0 if remaining is None else remaining
        if total == expected_total or remaining < 120:
            break
        time.sleep(wait)
        wait = min(wait * 1.5, 8.0)
    assert total == expected_total, f"counted {total!r} before querying, wanted {expected_total!r}"

    qtys = [q for _, q in _SHIPMENTS]
    want = {"plain": str(len(set(qtys))), "doubled": str(len({q * 2 for q in qtys})),
            "residues": str(len({q % 4 for q in qtys}))}
    text = ("stats count_distinct(qty) as plain, count_distinct(qty * 2) as doubled, "
            "count_distinct(qty % 4) as residues")
    rows = _query(logs, scope, text)
    assert rows == [want], f"{text!r} returned {rows!r}, expected {[want]!r}"

    per_lane: dict[str, int] = {}
    for lane, _ in _SHIPMENTS:
        per_lane[lane] = per_lane.get(lane, 0) + 1
    staged_want = {"sizes": str(len(set(per_lane.values()))), "lanes": str(len(per_lane))}
    staged = "stats count(*) as n by lane | stats count_distinct(n) as sizes, count(*) as lanes"
    rows = _query(logs, scope, staged)
    assert rows == [staged_want], (
        f"{staged!r} over per-lane counts {sorted(per_lane.items())!r} returned {rows!r}, "
        f"expected {[staged_want]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
