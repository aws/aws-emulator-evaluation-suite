"""insights-dedup-keeps-every-event-missing-the-key."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-dedup-keeps-every-event-missing-the-key"
GROUP = "insights"
SERVICES = ["logs"]

# seq -> svc; None writes an event that carries no svc key at all.
_EVENTS = [(1, "web"), (2, "web"), (3, None), (4, "db"), (5, None), (6, "db"), (7, "web")]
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


def _table(logs, group, query, window):
    answer = _finished(logs, group, query, window)
    assert answer["status"] == "Complete", f"{query!r} ended {answer['status']!r}"
    return [
        {c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in answer["results"]
    ]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """dedup svc after sort keeps the first event per svc value and every event with no svc,
    since a null is never a duplicate; filtering isPresent(svc) first drops those events.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Dedup.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqdd-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="requests")

    first_ms = int(time.time() * 1000) - 60_000
    events = []
    for seq, svc in _EVENTS:
        body = {"seq": seq} if svc is None else {"seq": seq, "svc": svc}
        events.append({"timestamp": first_ms + seq * 1000, "message": json.dumps(body)})
    logs.put_log_events(logGroupName=group, logStreamName="requests", logEvents=events)

    now_s = int(time.time())
    window = (now_s - 600, now_s + 120)

    # Ingested events become queryable after a short indexing delay: wait until all are counted.
    counted = None
    for _attempt in range(10):
        counted = _table(logs, group, "stats count(*) as n", window)
        if counted == [{"n": str(len(_EVENTS))}]:
            break
        time.sleep(2 + _attempt)
    assert counted == [{"n": str(len(_EVENTS))}], f"the group never counted all events: {counted!r}"

    kept = _table(logs, group, "fields seq, svc | sort seq asc | dedup svc", window)
    want = [{"seq": "1", "svc": "web"}, {"seq": "3"}, {"seq": "4", "svc": "db"}, {"seq": "5"}]
    assert kept == want, f"dedup svc returned {kept!r}, expected {want!r}"

    present = _table(
        logs, group, "fields seq, svc | filter isPresent(svc) | sort seq asc | dedup svc", window
    )
    want = [{"seq": "1", "svc": "web"}, {"seq": "4", "svc": "db"}]
    assert present == want, f"isPresent then dedup returned {present!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
