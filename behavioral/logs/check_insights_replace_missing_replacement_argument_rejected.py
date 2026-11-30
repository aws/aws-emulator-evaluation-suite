"""insights-replace-missing-replacement-argument-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-replace-missing-replacement-argument-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_TERMINAL = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"StartQuery accepted a query it should refuse, returning {answer!r}")


def _wait_budget(ctx, floor_s: float, share: float) -> float:
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 240.0) * share)


def _query_rows(logs, group, start_s, end_s, text, budget_s):
    """Rows of one completed Insights query, each a {field: value} dict without @ptr."""
    qid = logs.start_query(logGroupName=group, startTime=start_s, endTime=end_s,
                           queryString=text)["queryId"]
    deadline = time.monotonic() + budget_s
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _TERMINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"query {text!r} still {got['status']!r} after {budget_s:.0f}s")
        time.sleep(1.0)
    assert got["status"] == "Complete", f"query {text!r} ended {got['status']!r}, wanted 'Complete'"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in got["results"]]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartQuery refuses replace() given only a field and a search value with MalformedQueryException,
    starts no query, and the same projection with its replacement argument rewrites every match.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-insights-replace-")
    stream = ctx.unique_name("src-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: logs.delete_log_group(logGroupName=g))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    words = ["red-cat-red", "blue-dog", "red"]
    t0 = int(time.time() * 1000) - 60_000
    logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": t0 + i * 1000, "message": json.dumps({"seq": i, "word": w})}
                   for i, w in enumerate(words)],
    )
    start_s, end_s = t0 // 1000 - 300, int(time.time()) + 300

    broken = "fields seq, replace(word, \"red\") as swapped | sort seq asc"
    code, message = _refusal(lambda: logs.start_query(
        logGroupName=group, startTime=start_s, endTime=end_s, queryString=broken))
    # The message opens with the arity complaint and a [start,end] character span into the
    # service's own rewritten query text; only that leading clause is graded.
    lead = re.match(r"Too Few Arguments \(\[(\d+),(\d+)\]\)", message or "")
    lo, hi = (int(lead.group(1)), int(lead.group(2))) if lead else (-1, -1)
    assert 0 <= lo < hi, f"expected the message to open with a [start,end] span, got {message!r}"
    clause = lead.group(0)
    assert (code, clause) == ("MalformedQueryException", f"Too Few Arguments ([{lo},{hi}])"), (
        f"expected ('MalformedQueryException', 'Too Few Arguments ([start,end])'), "
        f"got {(code, message)!r}"
    )

    started = logs.describe_queries(logGroupName=group).get("queries", [])
    assert started == [], f"a refused StartQuery must start no query, describe_queries listed {started!r}"

    # Legal neighbour: the same projection with its third argument. Ingestion is asynchronous, so
    # the query is re-run until every event is visible to it.
    good = "fields seq, replace(word, \"red\", \"green\") as swapped | sort seq asc"
    budget = _wait_budget(ctx, 60.0, 0.6)
    deadline = time.monotonic() + budget
    while True:
        rows = _query_rows(logs, group, start_s, end_s, good, _wait_budget(ctx, 20.0, 0.25))
        if len(rows) >= len(words) or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    got = [(int(r["seq"]), r.get("swapped")) for r in rows]
    expected = [(i, w.replace("red", "green")) for i, w in enumerate(words)]
    assert got == expected, f"replace() with three arguments: expected {expected!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
