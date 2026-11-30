"""insights-parse-regex-without-named-capture-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-parse-regex-without-named-capture-rejected"
GROUP = "logs-insights"
SERVICES = ["logs"]

_STOPPED = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _delete_group(logs, name):
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartQuery accepted the query and returned {out!r}")


def _settle(ctx, logs, query_id, cap_s=120.0):
    left = ctx.time_left()
    until = time.monotonic() + (min(cap_s, left - 30) if left else cap_s)
    while True:
        out = logs.get_query_results(queryId=query_id)
        if out["status"] in _STOPPED:
            return out
        if time.monotonic() > until:
            raise AssertionError(f"query {out['status']!r} after {cap_s}s")
        time.sleep(1)


# The compile refusal's message: fixed text around the service suffix's per-request UUID.
_HEAD = ("Query cannot be compiled (Service: AWSLogs; Status Code: 400; "
         "Error Code: MalformedQueryException; Request ID: ")
_TAIL = "; Proxy: null)"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """`parse` with a regular expression that has no named capture group is refused at StartQuery with
    MalformedQueryException and starts no query, while the same pattern with a named group extracts.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Parse.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-parse-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _delete_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName="orders")
    now_ms = int(time.time() * 1000)
    totals = [17, 230, 4]
    logs.put_log_events(
        logGroupName=group, logStreamName="orders",
        logEvents=[{"timestamp": now_ms + i, "message": f"order shipped total={t} units"}
                   for i, t in enumerate(totals)],
    )
    start_s, end_s = now_ms // 1000 - 300, now_ms // 1000 + 300
    started = []

    # The legal neighbour: a named group makes the same regex extract one field per event.
    named = r"parse @message /total=(?<amount>\d+)/ | display amount"
    deadline = time.monotonic() + 150
    while True:
        qid = logs.start_query(logGroupNames=[group], startTime=start_s, endTime=end_s,
                               queryString=named)["queryId"]
        started.append(qid)
        res = _settle(ctx, logs, qid)
        assert res["status"] == "Complete", f"named-group parse ended {res['status']!r}"
        amounts = sorted(int(c["value"]) for row in res["results"] for c in row
                         if c["field"] == "amount")
        if amounts == sorted(totals):
            break
        assert time.monotonic() < deadline, f"named-group parse extracted {amounts!r}, want {totals!r}"
        time.sleep(2)

    unnamed = r"parse @message /total=(\d+)/ | display amount"
    got = _refusal(lambda: logs.start_query(logGroupNames=[group], startTime=start_s,
                                            endTime=end_s, queryString=unnamed))
    assert got[0] == "MalformedQueryException", (
        f"a parse regex with no named group refused with {got[0]!r}, not MalformedQueryException"
    )
    msg = got[1]
    assert msg.startswith(_HEAD) and msg.endswith(_TAIL), (
        f"a parse regex with no named group gave {msg!r}"
    )
    assert _UUID.fullmatch(msg[len(_HEAD):-len(_TAIL)]), (
        f"a parse regex with no named group gave {msg!r}"
    )

    # The refused call left no query behind: the group lists only the queries that were started.
    listed = set()
    poll_until = time.monotonic() + 60
    while True:
        pages = logs.get_paginator("describe_queries").paginate(logGroupName=group)
        listed = {q["queryId"] for page in pages for q in page["queries"]}
        if set(started) <= listed:
            break
        assert time.monotonic() < poll_until, (
            f"DescribeQueries lists {len(listed)} queries, missing started ones"
        )
        time.sleep(2)
    assert listed == set(started), (
        f"DescribeQueries lists {len(listed)} queries for the group, expected the "
        f"{len(started)} that were started"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
