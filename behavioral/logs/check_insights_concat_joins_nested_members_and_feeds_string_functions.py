"""insights-concat-joins-nested-members-and-feeds-string-functions."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-concat-joins-nested-members-and-feeds-string-functions"
GROUP = "insights"
SERVICES = ["logs"]

_STOPPED = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")

# Each event's nested request object, with members missing on purpose in some of them.
_EVENTS = [
    {"n": 1, "req": {"method": "GET", "path": "/cart"}, "user": "ana"},
    {"n": 2, "req": {"method": "POST"}, "user": "bo"},
    {"n": 3, "req": {"path": "/help"}},
    {"n": 4, "user": "cy"},
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _query_rows(logs, group: str, frame, text: str, wait_s: float) -> list[dict]:
    qid = logs.start_query(logGroupNames=[group], startTime=frame[0], endTime=frame[1], queryString=text)["queryId"]
    until = time.monotonic() + wait_s
    while True:
        out = logs.get_query_results(queryId=qid)
        if out["status"] in _STOPPED:
            break
        assert time.monotonic() < until, f"{text!r} remained {out['status']!r} past its wait"
        time.sleep(1)
    assert out["status"] == "Complete", f"{text!r} ended {out['status']!r}"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in out["results"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """concat() reads nested JSON members by dotted path, treating an absent member as empty text,
    and its result is a string that strlen(), toupper() and stats grouping consume per event."""
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqnest-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="web")
    at = int(time.time() * 1000) - 70_000
    put = logs.put_log_events(
        logGroupName=group, logStreamName="web",
        logEvents=[{"timestamp": at + i * 400, "message": json.dumps(e)} for i, e in enumerate(_EVENTS)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events rejected: {put['rejectedLogEventsInfo']!r}"

    now = int(time.time())
    frame = (now - 1800, now + 180)
    left = ctx.time_left()
    wait_s = 120.0 if left is None else max(20.0, min(120.0, left - 60.0))

    def joined(e: dict) -> str:
        return e.get("req", {}).get("method", "") + " " + e.get("req", {}).get("path", "")

    per_event = ("fields n, concat(req.method, ' ', req.path) as route, "
                 "strlen(concat(user, req.path)) as width, toupper(concat(user, '@', req.method)) as who "
                 "| sort n asc")
    want = [
        {"n": str(e["n"]), "route": joined(e),
         "width": str(len(e.get("user", "") + e.get("req", {}).get("path", ""))),
         "who": (e.get("user", "") + "@" + e.get("req", {}).get("method", "")).upper()}
        for e in _EVENTS
    ]
    until = time.monotonic() + wait_s
    rows = _query_rows(logs, group, frame, per_event, wait_s)
    while len(rows) < len(want) and time.monotonic() < until:
        time.sleep(2)  # events become queryable shortly after the put; re-run until every one is
        rows = _query_rows(logs, group, frame, per_event, wait_s)
    assert rows == want, f"{per_event!r} returned {rows!r}; expected {want!r}"

    grouped = "fields concat(req.method, '|') as m | stats count() as c by m | sort m asc"
    tally: dict[str, int] = {}
    for e in _EVENTS:
        key = e.get("req", {}).get("method", "") + "|"
        tally[key] = tally.get(key, 0) + 1
    want_grouped = [{"m": k, "c": str(tally[k])} for k in sorted(tally)]
    rows = _query_rows(logs, group, frame, grouped, wait_s)
    assert rows == want_grouped, f"{grouped!r} returned {rows!r}; expected {want_grouped!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
