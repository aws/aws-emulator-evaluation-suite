"""insights-limit-negative-or-non-numeric-count-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-limit-negative-or-non-numeric-count-rejected"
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
    """limit takes a non-negative integer: limit -1 and limit abc are refused at the offending symbol
    and start no query, while limit 2 after a sort returns exactly the first two events of that order.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Limit.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqlneg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="ticks")
    t0 = int(time.time() * 1000) - 90_000
    ticks = [17, 3, 42, 8, 25]
    put = logs.put_log_events(
        logGroupName=group, logStreamName="ticks",
        logEvents=[{"timestamp": t0 + i * 1_000, "message": json.dumps({"n": n})} for i, n in enumerate(ticks)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"
    now = int(time.time())
    span = (now - 900, now + 60)
    head = len(_compiled_head(group, span))

    lead = "fields n | sort n desc | limit "
    for count, symbol in (("-1", "-"), ("abc", "abc")):
        bad = lead + count
        code, msg, rid = _turned_down(logs, bad, group, span)
        assert (code, msg) == ("MalformedQueryException", (
            f"unexpected symbol found {symbol} at line 1 and position {head + len(lead)} " + _TAIL.format(rid)
        )), f"{bad!r} was refused with {code!r} {msg!r}"
    started = logs.describe_queries(logGroupName=group)["queries"]
    assert started == [], f"refused queries must not be listed as started, got {started!r}"

    good = lead + "2"
    want = [{"n": str(n)} for n in sorted(ticks, reverse=True)[:2]]
    budget = _spend(ctx, 150.0)
    until = time.monotonic() + budget
    while True:
        rows = _table(logs, good, group, span, budget)
        if rows == want or time.monotonic() >= until:
            break
        time.sleep(2)  # ingested events become queryable shortly after the put
    assert rows == want, f"{good!r} returned {rows!r}, expected the two largest n: {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
