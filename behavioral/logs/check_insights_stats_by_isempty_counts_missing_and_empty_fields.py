"""insights-stats-by-isempty-counts-missing-and-empty-fields."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-stats-by-isempty-counts-missing-and-empty-fields"
GROUP = "insights-string-functions"
SERVICES = ["logs"]

# Each event carries an id and a `note` in one of the states isempty() and isblank() tell apart.
_EVENTS = [
    ("absent", {}),
    ("empty", {"note": ""}),
    ("space", {"note": " "}),
    ("word", {"note": "kept"}),
    ("zero", {"note": "0"}),
]
_ENDED = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}


def _gone_ok(fn, *missing: str):
    """Cleanup that tolerates only the listed not-found codes and raises on any other failure."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return undo


def _wait_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(15.0, min(cap, left - 30.0))


def _rows(ctx, logs, group: str, window, text: str) -> list[dict]:
    """Run ``text`` over ``window`` to a final status and return its rows as dicts."""
    qid = logs.start_query(
        logGroupNames=[group], startTime=window[0], endTime=window[1], queryString=text
    )["queryId"]
    stop = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _ENDED:
            break
        assert time.monotonic() < stop, f"{text!r} still {res['status']!r} at its deadline"
        time.sleep(1)
    assert res["status"] == "Complete", f"{text!r} ended {res['status']!r}, expected 'Complete'"
    return [{c["field"]: c["value"] for c in row if not c["field"].startswith("@")} for row in res["results"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """stats over isempty() counts 2 of 5 events (missing and empty note) and isblank() 3 (also the
    whitespace note); grouping by isempty(note), inline or by alias, yields the buckets 1:2 and 0:3.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-ins-isempty-stats-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="s")

    t0 = int(time.time() * 1000) - 60_000
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="s",
        logEvents=[
            {"timestamp": t0 + i * 100, "message": json.dumps({"id": key, **body})}
            for i, (key, body) in enumerate(_EVENTS)
        ],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"
    window = (t0 // 1000 - 300, t0 // 1000 + 300)

    # Ingestion is asynchronous: wait until every planted event is counted.
    stop = time.monotonic() + _wait_s(ctx, 180.0)
    while True:
        counted = _rows(ctx, logs, group, window, "stats count(*) as c")
        c = int(counted[0]["c"]) if counted else 0
        if c == len(_EVENTS):
            break
        assert c < len(_EVENTS), f"count(*) reached {c}, more than the {len(_EVENTS)} events planted"
        assert time.monotonic() < stop, f"only {c} of {len(_EVENTS)} events became queryable"
        time.sleep(2)

    sums = _rows(ctx, logs, group, window, "stats sum(isempty(note)) as e, sum(isblank(note)) as b, count(*) as c")
    assert sums == [{"e": "2", "b": "3", "c": "5"}], (
        f"sum(isempty)/sum(isblank)/count(*) were {sums!r}, expected [{{'e': '2', 'b': '3', 'c': '5'}}]"
    )

    want = {"1": "2", "0": "3"}
    for text in ("stats count(*) as c by isempty(note) as e",
                 "fields isempty(note) as e | stats count(*) as c by e"):
        buckets = {r.get("e"): r.get("c") for r in _rows(ctx, logs, group, window, text)}
        assert buckets == want, f"{text!r} gave buckets {buckets!r}, expected {want!r}"

    top = _rows(ctx, logs, group, window, "fields id, isempty(note) as e | sort e desc | limit 2")
    assert sorted((r.get("id"), r.get("e")) for r in top) == [("absent", "1"), ("empty", "1")], (
        f"the two rows flagged first were {top!r}, expected absent and empty, each with flag 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
