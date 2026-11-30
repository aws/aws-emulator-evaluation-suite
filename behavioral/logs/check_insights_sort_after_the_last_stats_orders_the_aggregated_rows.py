"""insights-sort-after-the-last-stats-orders-the-aggregated-rows."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-sort-after-the-last-stats-orders-the-aggregated-rows"
GROUP = "logs-insights-grammar"
SERVICES = ["logs"]

_TERMINAL = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
# (team, worker, units): per-worker sums are 9, 4 | 2, 15 | 7, 6, so team peaks are 9, 15 and 7.
_EVENTS = [
    ("red", "w1", 4), ("red", "w1", 5), ("red", "w2", 4),
    ("blue", "w3", 2), ("blue", "w4", 10), ("blue", "w4", 5),
    ("green", "w5", 7), ("green", "w6", 1), ("green", "w6", 5),
]
_FIRST = "stats sum(units) as total by team, worker"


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


def _ordered(logs, group, text, window, deadline, want_len):
    """Rows of ``text`` once all seeded teams are visible; Insights indexes new events after a lag."""
    rows: list = []
    for _ in range(10):
        result = _query(logs, group, text, window, deadline)
        assert result["status"] == "Complete", f"query {text!r} ended {result['status']!r}"
        rows = _rows(result)
        if len(rows) == want_len or time.monotonic() > deadline:
            break
        time.sleep(2)
    return [(r.get("team"), r.get("peak")) for r in rows]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """`sort` after the last of two `stats` orders the second stage's rows by its field, asc and
    desc, while the same `sort` placed before the last `stats` is refused at StartQuery.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Sort.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqsortstats-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_missing(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="work")
    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="work", logEvents=[
        {"timestamp": now_ms - 25_000 + i * 200, "message": json.dumps({"team": t, "worker": w, "units": u})}
        for i, (t, w, u) in enumerate(_EVENTS)
    ])
    window = (now_ms // 1000 - 900, now_ms // 1000 + 300)
    left = ctx.time_left()
    deadline = time.monotonic() + (180 if left is None else max(30, min(180, left - 60)))

    sums: dict = {}
    for t, w, u in _EVENTS:
        sums[(t, w)] = sums.get((t, w), 0) + u
    peaks: dict = {}
    for (t, _w), total in sums.items():
        peaks[t] = max(peaks.get(t, 0), total)
    by_peak = sorted(peaks.items(), key=lambda kv: kv[1])

    misplaced = f"{_FIRST} | sort total desc | stats max(total) as peak by team"
    got = _refused(lambda: logs.start_query(
        logGroupNames=[group], startTime=window[0], endTime=window[1], queryString=misplaced))
    assert got == ("MalformedQueryException", "Compile Error - sort or limit must be used after last stats command"), (
        f"sort before the last stats was refused with {got!r}"
    )

    desc = _ordered(logs, group, f"{_FIRST} | stats max(total) as peak by team | sort peak desc",
                    window, deadline, len(peaks))
    want_desc = [(t, str(p)) for t, p in reversed(by_peak)]
    assert [(t, float(p)) for t, p in desc] == [(t, float(p)) for t, p in want_desc], (
        f"sort peak desc returned {desc!r}; expected {want_desc!r}"
    )
    asc = _ordered(logs, group, f"{_FIRST} | stats max(total) as peak by team | sort peak asc",
                   window, deadline, len(peaks))
    assert [t for t, _p in asc] == [t for t, _p in by_peak], (
        f"sort peak asc returned {asc!r}; expected team order {[t for t, _p in by_peak]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
