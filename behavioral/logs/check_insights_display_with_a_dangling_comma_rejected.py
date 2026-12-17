"""insights-display-with-a-dangling-comma-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-display-with-a-dangling-comma-rejected"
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
    """A display field list ending in a comma is refused at its end of input and starts no query,
    while the same list without the comma projects exactly the listed fields.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Display.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqdcom-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="parcels")
    t0 = int(time.time() * 1000) - 90_000
    parcels = [("p1", "north", 4), ("p2", "south", 9), ("p3", "north", 2)]
    put = logs.put_log_events(
        logGroupName=group, logStreamName="parcels",
        logEvents=[
            {"timestamp": t0 + i * 1_000, "message": json.dumps({"tag": t, "depot": d, "kg": k})}
            for i, (t, d, k) in enumerate(parcels)
        ],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"
    now = int(time.time())
    span = (now - 900, now + 60)
    head = len(_compiled_head(group, span))

    bad = "fields tag, depot, kg | sort tag asc | display tag, depot,"
    code, msg, rid = _turned_down(logs, bad, group, span)
    # The parser runs out of input right after the comma: the position is the compiled text's length.
    assert (code, msg) == ("MalformedQueryException", (
        f"unexpected symbol found <EOF> at line 1 and position {head + len(bad)} " + _TAIL.format(rid)
    )), f"{bad!r} was refused with {code!r} {msg!r}"
    started = logs.describe_queries(logGroupName=group)["queries"]
    assert started == [], f"the refused query must not be listed as started, got {started!r}"

    good = bad.rstrip(",")
    want = [{"tag": t, "depot": d} for t, d, _ in parcels]
    budget = _spend(ctx, 150.0)
    until = time.monotonic() + budget
    while True:
        rows = _table(logs, good, group, span, budget)
        if rows == want or time.monotonic() >= until:
            break
        time.sleep(2)  # ingested events become queryable shortly after the put
    assert rows == want, f"{good!r} returned {rows!r}, expected only tag and depot per parcel: {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
