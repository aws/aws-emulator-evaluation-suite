"""insights-sortslast-skips-events-without-the-field."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-sortslast-skips-events-without-the-field"
GROUP = "insights-grammar"
SERVICES = ["logs"]

# Per group, in ingestion order; None means the event carries no `v`. The newest event of
# east and north lacks the field, so a "latest event" reading would come back empty, and in
# every group the newest present value is not the one that sorts last.
_EVENTS = [
    ("east", "item10"), ("east", "item2"), ("east", None),
    ("west", None), ("west", "7"), ("west", "zeta"),
    ("north", None), ("north", None),
]


def _limit(ctx, cap: float) -> float:
    """``cap`` seconds, cut to the runner's remaining time less a margin, at least 20."""
    left = ctx.time_left()
    return cap if left is None else max(20.0, min(cap, left - 45.0))


def _delete_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _result(logs, ctx, group: str, window: tuple, text: str) -> list[dict]:
    """Rows of a completed ``text`` query, each a field->value dict without @ptr."""
    qid = logs.start_query(logGroupName=group, startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    stop = time.monotonic() + _limit(ctx, 120.0)
    while True:
        page = logs.get_query_results(queryId=qid)
        if page["status"] not in ("Scheduled", "Running"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{text!r} had not finished ({page['status']!r}) in time")
        time.sleep(1.0)
    assert page["status"] == "Complete", f"{text!r} ended {page['status']!r}"
    return [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in page["results"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """stats sortsLast(v) by a field ignores events that lack v: each group yields the last of
    its present values in natural order, and a group with no v at all yields no value for it.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Sort.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-sortslast-absent-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _delete_group(logs, g))
    logs.create_log_stream(logGroupName=group, logStreamName="sparse")
    first = int(time.time() * 1000) - 60_000
    events = []
    for i, (grp, v) in enumerate(_EVENTS):
        body = {"grp": grp, "n": i} if v is None else {"grp": grp, "n": i, "v": v}
        events.append({"timestamp": first + 500 * i, "message": json.dumps(body)})
    put = logs.put_log_events(logGroupName=group, logStreamName="sparse", logEvents=events)
    assert not put.get("rejectedLogEventsInfo"), f"events refused: {put['rejectedLogEventsInfo']!r}"
    window = (first // 1000 - 600, int(time.time()) + 300)

    # New events reach Insights asynchronously; read the count until all are there.
    for attempt in range(12):
        tally = _result(logs, ctx, group, window, "stats count(*) as n")
        if tally and tally[0].get("n") == str(len(_EVENTS)):
            break
        assert attempt < 11, f"not every event became queryable; last count {tally!r}"
        time.sleep(2.0)

    text = "stats sortsLast(v) as last, count(v) as with_v, count(*) as total by grp | sort grp asc"
    rows = _result(logs, ctx, group, window, text)
    # Natural order: item2 < item10 (digit runs by length), and the number 7 after every text.
    # A group where no event has v carries neither aggregate over v, only its own count.
    want = [
        {"grp": "east", "last": "item10", "with_v": "2", "total": "3"},
        {"grp": "north", "total": "2"},
        {"grp": "west", "last": "7", "with_v": "2", "total": "3"},
    ]
    assert rows == want, f"{text!r}: expected {want!r}, got {rows!r}"

    # Ungrouped, the absent events still do not hide the overall last value.
    text = "stats sortsLast(v) as last, count(*) as total"
    rows = _result(logs, ctx, group, window, text)
    want = [{"last": "7", "total": str(len(_EVENTS))}]
    assert rows == want, f"{text!r}: expected {want!r}, got {rows!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
