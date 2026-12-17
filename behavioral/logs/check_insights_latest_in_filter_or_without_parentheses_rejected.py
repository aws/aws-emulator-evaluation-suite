"""insights-latest-in-filter-or-without-parentheses-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-latest-in-filter-or-without-parentheses-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_DONE = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
_TAIL = "(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; Request ID: {}; Proxy: null)"
# The message names the query service's own request id, which differs from the API call's.
_INNER_ID = re.compile(r"; Request ID: ([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}); Proxy: null\)$")


def _drop(undo, *gone):
    """Cleanup that raises unless ``undo`` succeeds or answers one of the ``gone`` codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return go


def _spend(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(20.0, min(want, left - 40.0))


def _compiled_head(group: str, span) -> str:
    """The text the service puts ahead of a query: offsets in its refusals count from here."""
    return f'SOURCE "{group}" START={span[0] * 1000} END={span[1] * 1000 + 999} | '


def _turned_down(logs, query: str, group: str, span):
    """(code, message, request id in the message) StartQuery answers ``query`` with; a start raises."""
    try:
        started = logs.start_query(logGroupName=group, startTime=span[0], endTime=span[1], queryString=query)
    except ClientError as err:
        msg = err.response["Error"]["Message"]
        inner = _INNER_ID.search(msg)
        assert inner, f"{query!r}: the refusal {msg!r} does not end with the service's request id"
        return err.response["Error"]["Code"], msg, inner.group(1)
    logs.stop_query(queryId=started["queryId"])
    raise AssertionError(f"StartQuery took {query!r} and returned {started['queryId']!r}; it must refuse it")


def _table(logs, query: str, group: str, span, budget: float):
    """Rows of a finished query as field->value dicts, without @ptr."""
    qid = logs.start_query(logGroupName=group, startTime=span[0], endTime=span[1], queryString=query)["queryId"]
    stop = time.monotonic() + budget
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _DONE:
            break
        assert time.monotonic() < stop, f"{query!r} was {res['status']!r} after {budget:.0f}s"
        time.sleep(1)
    assert res["status"] == "Complete", f"{query!r} finished {res['status']!r}"
    return [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in res["results"]]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """latest() inside filter is refused as an aggregation not allowed there, and latest without
    parentheses as an unexpected symbol, neither starting a query; stats latest(amt) by host
    returns each host's value from its newest-timestamped event.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqlatf-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="readings")
    t0 = int(time.time() * 1000) - 90_000
    # Each host's newest reading is neither its largest nor its smallest value.
    readings = [
        (t0, "alpha", 30), (t0 + 1_000, "beta", 8), (t0 + 2_000, "alpha", 11),
        (t0 + 3_000, "beta", 95), (t0 + 4_000, "alpha", 70), (t0 + 5_000, "beta", 41),
        (t0 + 6_000, "alpha", 52),
    ]
    put = logs.put_log_events(
        logGroupName=group, logStreamName="readings",
        logEvents=[{"timestamp": ts, "message": json.dumps({"host": h, "amt": a})} for ts, h, a in readings],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"
    now = int(time.time())
    span = (now - 900, now + 60)
    head = len(_compiled_head(group, span))

    in_filter = "filter latest(amt) > 10"
    code, msg, rid = _turned_down(logs, in_filter, group, span)
    # The refusal quotes the command with its spaces removed and spans it in the compiled text.
    assert (code, msg) == ("MalformedQueryException", (
        f"No aggregation function expression allowed: {in_filter.replace(' ', '')} "
        f"([{head},{head + len(in_filter) - 1}]) " + _TAIL.format(rid)
    )), f"{in_filter!r} was refused with {code!r} {msg!r}"

    bare = "stats latest amt by host"
    code, msg, rid = _turned_down(logs, bare, group, span)
    at = head + bare.index("amt")
    assert (code, msg) == ("MalformedQueryException", (
        f"unexpected symbol found amt at line 1 and position {at} " + _TAIL.format(rid)
    )), f"{bare!r} was refused with {code!r} {msg!r}"
    started = logs.describe_queries(logGroupName=group)["queries"]
    assert started == [], f"refused queries must not be listed as started, got {started!r}"

    good = "stats latest(amt) as newest by host | sort host asc"
    want = [{"host": "alpha", "newest": "52"}, {"host": "beta", "newest": "41"}]
    budget = _spend(ctx, 150.0)
    until = time.monotonic() + budget
    while True:
        rows = _table(logs, good, group, span, budget)
        if rows == want or time.monotonic() >= until:
            break
        time.sleep(2)  # ingested events become queryable shortly after the put
    assert rows == want, f"{good!r} returned {rows!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
