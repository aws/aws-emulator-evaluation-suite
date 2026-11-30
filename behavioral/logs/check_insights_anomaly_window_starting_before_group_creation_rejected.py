"""insights-anomaly-window-starting-before-group-creation-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-anomaly-window-starting-before-group-creation-rejected"
GROUP = "logs-insights-grammar"
SERVICES = ["logs"]

_TERMINAL = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
_BASELINE_REFUSAL = (
    "Compile Error - Anomaly compilation Failed : Query's baseline end time is either before the "
    "log groups creation time or exceeds the log groups log retention settings"
)
_LINES = [f"session s{i} opened by 192.0.2.{i + 10}" for i in range(10)] + [
    "cache tier cold restart", "cache tier warm restart",
]


def _drop_missing(undo):
    """Run ``undo``; a resource already gone is the only error that passes."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refused(fn):
    """(code, text) of the refusal ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        # The service appends its request envelope; only the leading text is the documented answer.
        tail = re.fullmatch(
            r"(.*) \(Service: AWSLogs; Status Code: 400; Error Code: (\w+); "
            r"Request ID: [0-9a-f-]{36}; Proxy: null\)", message, re.S)
        if tail and tail.group(2) == code:
            return code, tail.group(1)
        return code, message
    raise AssertionError(f"StartQuery was expected to refuse the query but returned {answer!r}")


def _rows(result):
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in result["results"]]


def _query(logs, group, text, window, deadline):
    """Run ``text`` once over ``group`` and return its terminal GetQueryResults answer."""
    qid = logs.start_query(logGroupNames=[group], startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _TERMINAL:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"query {text!r} still {got['status']!r} at its deadline")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """`anomaly` compares against a baseline inside the group's life: a window opening before the
    group existed is refused, while one opening after it completes and flags only found patterns.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Anomaly.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqanomaly-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_missing(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="sessions")
    created_ms = next(
        g["creationTime"]
        for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=group)
        for g in page["logGroups"] if g["logGroupName"] == group
    )
    # Insights windows are whole seconds: the window opens on the first second wholly after the
    # group's creation, and the events are stamped once the clock has passed into that second.
    opens_s = created_ms // 1000 + 1
    for _ in range(10):
        if time.time() >= opens_s + 1:
            break
        time.sleep(0.5)
    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="sessions", logEvents=[
        {"timestamp": max(now_ms - 900, opens_s * 1000 + 100) + i * 50, "message": line}
        for i, line in enumerate(_LINES)
    ])
    closes_s = now_ms // 1000 + 300
    left = ctx.time_left()
    deadline = time.monotonic() + (180 if left is None else max(30, min(180, left - 60)))

    got = _refused(lambda: logs.start_query(
        logGroupNames=[group], startTime=opens_s - 600, endTime=closes_s,
        queryString="pattern @message | anomaly"))
    assert got == ("MalformedQueryException", _BASELINE_REFUSAL), (
        f"anomaly over a window opening before the group existed was refused with {got!r}"
    )
    listed = logs.describe_queries(logGroupName=group)["queries"]
    assert listed == [], f"the refused query left {len(listed)} query record(s) on the group: {listed!r}"

    patterns: list = []
    for _ in range(10):
        result = _query(logs, group, "pattern @message", (opens_s, closes_s), deadline)
        assert result["status"] == "Complete", f"the pattern query ended {result['status']!r}"
        patterns = _rows(result)
        if sum(int(r.get("@sampleCount", 0)) for r in patterns) == len(_LINES):
            break
        if time.monotonic() > deadline:
            break
        time.sleep(2)
    sampled = sum(int(r.get("@sampleCount", 0)) for r in patterns)
    assert sampled == len(_LINES), (
        f"patterns {[(r.get('@pattern'), r.get('@sampleCount')) for r in patterns]!r} cover {sampled} of "
        f"{len(_LINES)} events"
    )

    result = _query(logs, group, "pattern @message | anomaly", (opens_s, closes_s), deadline)
    assert result["status"] == "Complete", (
        f"anomaly over a window opening after the group's creation ended {result['status']!r}"
    )
    known = {r.get("@PatternId") for r in patterns}
    flagged = _rows(result)
    stray = [r for r in flagged if r.get("@PatternId") not in known]
    assert stray == [], (
        f"anomaly flagged {[(r.get('@PatternId'), r.get('@pattern')) for r in stray]!r}, none of which "
        f"is among the {len(known)} patterns the pattern command found"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
