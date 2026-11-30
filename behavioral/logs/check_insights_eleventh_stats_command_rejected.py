"""insights-eleventh-stats-command-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-eleventh-stats-command-rejected"
GROUP = "logs-insights-grammar"
SERVICES = ["logs"]

_TERMINAL = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
_SEEDED = 6


def _drop_missing(undo):
    """Run ``undo``; a resource already gone is the only error that passes."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _chain(n):
    """A query of ``n`` stats commands, each aggregating the single field the previous one made."""
    parts = ["stats count(*) as a0"] + [f"stats max(a{i - 1}) as a{i}" for i in range(1, n)]
    return " | ".join(parts)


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
    """A query holds at most 10 `stats` commands: an 11th is refused before any query starts, while
    the 10-command chain completes and carries the event count through every stage.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lq11stats-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_missing(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="chain")
    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="chain", logEvents=[
        {"timestamp": now_ms - 20_000 + i * 250, "message": f"step {i} done"} for i in range(_SEEDED)
    ])
    window = (now_ms // 1000 - 900, now_ms // 1000 + 300)
    left = ctx.time_left()
    deadline = time.monotonic() + (180 if left is None else max(30, min(180, left - 60)))

    got = _refused(lambda: logs.start_query(
        logGroupNames=[group], startTime=window[0], endTime=window[1], queryString=_chain(11)))
    assert got == ("MalformedQueryException", "Compile Error - Maximum 10 stats commands are allowed"), (
        f"an 11-stats query was refused with {got!r}"
    )
    listed = logs.describe_queries(logGroupName=group)["queries"]
    assert listed == [], f"the refused query left {len(listed)} query record(s) on the group: {listed!r}"

    rows: list = []
    for _ in range(10):
        result = _query(logs, group, _chain(10), window, deadline)
        assert result["status"] == "Complete", f"the 10-stats query ended {result['status']!r}"
        rows = _rows(result)
        if rows == [{"a9": str(_SEEDED)}] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert rows == [{"a9": str(_SEEDED)}], (
        f"the 10-stats chain returned {rows!r}; expected one row a9={_SEEDED} (the seeded event count)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
