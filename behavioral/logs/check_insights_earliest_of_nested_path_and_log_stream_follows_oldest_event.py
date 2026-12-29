"""insights-earliest-of-nested-path-and-log-stream-follows-oldest-event."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-earliest-of-nested-path-and-log-stream-follows-oldest-event"
GROUP = "insights-grammar"
SERVICES = ["logs"]

_FINISHED = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _query(logs, ctx, group: str, span: tuple[int, int], text: str) -> list[dict]:
    """Run ``text`` over ``group`` to completion and return its rows as dicts."""
    started = logs.start_query(
        logGroupName=group, startTime=span[0], endTime=span[1], queryString=text
    )
    qid = started["queryId"]
    assert isinstance(qid, str) and re.fullmatch(r"[!-~]{1,256}", qid), (
        f"StartQuery answered a query id of type {type(qid).__name__}, length {len(str(qid))}"
    )
    stop = time.monotonic() + max(10.0, min(120.0, (ctx.time_left() or 300.0) - 60.0))
    while True:
        out = logs.get_query_results(queryId=qid)
        if out["status"] in _FINISHED:
            break
        assert time.monotonic() < stop, f"{text!r} had not finished: {out['status']!r}"
        time.sleep(1)
    assert out["status"] == "Complete", f"{text!r} finished as {out['status']!r}"
    return [{cell["field"]: cell["value"] for cell in row} for row in out["results"]]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """earliest() over a dotted JSON path answers the nested value of the oldest event carrying
    it, and earliest(@logStream) names the stream that holds the oldest event, per group key.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-earliest-path-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    streams = ("blue", "green")
    for name in streams:
        logs.create_log_stream(logGroupName=group, logStreamName=name)

    origin = (int(time.time()) - 900) * 1000
    # The oldest event overall is in green; checkout's oldest event lacks req.user.
    events = {
        "blue": [
            (5, {"svc": "cart", "req": {"user": "ana", "id": 1}}),
            (15, {"svc": "cart", "req": {"user": "ben", "id": 2}}),
            (25, {"svc": "checkout", "req": {"user": "dee", "id": 3}}),
        ],
        "green": [
            (0, {"svc": "checkout", "req": {"id": 4}}),
            (12, {"svc": "checkout", "req": {"user": "cal", "id": 5}}),
            (30, {"svc": "cart", "req": {"user": "eve", "id": 6}}),
        ],
    }
    for name in streams:
        logs.put_log_events(logGroupName=group, logStreamName=name, logEvents=[
            {"timestamp": origin + sec * 1000, "message": json.dumps(body)}
            for sec, body in events[name]
        ])
    total = sum(len(v) for v in events.values())
    span = (origin // 1000 - 60, int(time.time()) + 60)

    stop = time.monotonic() + max(10.0, min(180.0, (ctx.time_left() or 300.0) - 90.0))
    while True:
        counted = _query(logs, ctx, group, span, "stats count(*) as n")
        if counted and counted[0].get("n") == str(total):
            break
        assert time.monotonic() < stop, f"{counted!r} of {total} events were queryable in time"
        time.sleep(2)

    overall = _query(logs, ctx, group, span,
                     "stats earliest(req.user) as first_user, earliest(@logStream) as first_stream,"
                     " earliest(req.id) as first_id")
    assert overall == [{"first_user": "ana", "first_stream": "green", "first_id": "4"}], (
        f"group-wide earliest gave {overall!r}; expected user ana (oldest event with a user),"
        " stream green and id 4 (the oldest event)"
    )

    per_svc = _query(logs, ctx, group, span,
                     "stats earliest(req.user) as first_user, earliest(@logStream) as first_stream"
                     " by svc | sort svc asc")
    want = [
        {"svc": "cart", "first_user": "ana", "first_stream": "blue"},
        {"svc": "checkout", "first_user": "cal", "first_stream": "green"},
    ]
    assert per_svc == want, f"earliest by svc gave {per_svc!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
