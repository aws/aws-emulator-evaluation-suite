"""insights-isempty-argument-count-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-isempty-argument-count-rejected"
GROUP = "insights"
SERVICES = ["logs"]

# The service appends its own request id to the text; the id is not the response's RequestId.
_SUFFIX = re.compile(
    r"^(?P<text>.*) \(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
    r"Request ID: (?P<rid>[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}); Proxy: null\)$"
)
_SPAN = re.compile(r"^(?P<what>[A-Za-z ]+) \(\[(?P<lo>\d+),(?P<hi>\d+)\]\)$")
_DONE = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _gone(undo, *missing: str):
    """Cleanup that raises on any failure except the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _run


def _wait_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(15.0, min(cap, left - 30.0))


def _stored(group: str, window, query: str) -> str:
    """The query text AWS compiles and DescribeQueries lists: the source and window, then the query."""
    return f'SOURCE "{group}" START={window[0] * 1000} END={window[1] * 1000 + 999} | {query}'


def _refused(logs, group: str, window, query: str):
    """(code, message) StartQuery raised; a query it started is stopped and the call fails."""
    lo, hi = window
    try:
        started = logs.start_query(logGroupNames=[group], startTime=lo, endTime=hi, queryString=query)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    logs.stop_query(queryId=started["queryId"])
    raise AssertionError(f"StartQuery accepted {query!r} (queryId {started['queryId']!r}); it must be refused")


def _span_of(message: str):
    """(text, lo, hi, rid) of a span-carrying refusal message."""
    outer = _SUFFIX.match(message)
    assert outer, f"refusal message lacks the service suffix: {message!r}"
    inner = _SPAN.match(outer["text"])
    assert inner, f"refusal text carries no [lo,hi] span: {outer['text']!r}"
    return inner["what"], int(inner["lo"]), int(inner["hi"]), outer["rid"]


def _complete(logs, qid: str, budget: float) -> dict:
    end = time.monotonic() + budget
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _DONE:
            return got
        if time.monotonic() > end:
            raise AssertionError(f"query {qid!r} still {got['status']!r} after {budget:.0f}s")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """isempty() with no argument or with two is refused at StartQuery with Too Few / Too Many Arguments
    spanning the offending command, and starts no query; one argument returns 1 for a missing or
    empty field and 0 for a value or whitespace."""
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqempty-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="app")
    t0 = int(time.time() * 1000) - 90_000
    docs = [{"n": 1, "note": ""}, {"n": 2}, {"n": 3, "note": "ok"}, {"n": 4, "note": "   "}]
    put = logs.put_log_events(
        logGroupName=group, logStreamName="app",
        logEvents=[{"timestamp": t0 + i * 500, "message": json.dumps(d)} for i, d in enumerate(docs)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events rejected: {put['rejectedLogEventsInfo']!r}"

    now = int(time.time())
    window = (now - 1800, now + 120)

    # Positive control first: the one-argument form completes with the documented values.
    want = [{"n": "1", "e": "1"}, {"n": "2", "e": "1"}, {"n": "3", "e": "0"}, {"n": "4", "e": "0"}]
    good = "fields n, isempty(note) as e | sort n asc"
    budget = _wait_s(ctx, 150.0)
    end = time.monotonic() + budget
    while True:
        qid = logs.start_query(
            logGroupNames=[group], startTime=window[0], endTime=window[1], queryString=good
        )["queryId"]
        res = _complete(logs, qid, budget)
        assert res["status"] == "Complete", f"{good!r} ended {res['status']!r}"
        rows = [{f["field"]: f["value"] for f in r if f["field"] != "@ptr"} for r in res["results"]]
        if len(rows) >= len(want) or time.monotonic() > end:
            break
        time.sleep(2)  # ingestion is eventually consistent; re-run until every event is visible
    assert rows == want, f"{good!r} returned {rows!r}; expected {want!r}"

    lead = "fields n | "
    # Spans count from the start of the compiled text, so the submitted query begins at len(base).
    base = len(_stored(group, window, ""))
    cases = [
        ("fields isempty() as e", "Too Few Arguments"),
        ("fields isempty(note, n) as e", "Too Many Arguments"),
    ]
    refused = []
    for command, what in cases:
        code, msg = _refused(logs, group, window, command)
        assert code == "MalformedQueryException", f"{command!r}: expected MalformedQueryException, got {code!r} {msg!r}"
        got_what, lo, hi, rid = _span_of(msg)
        assert (lo, hi) == (base, base + len(command) - 1), (
            f"{command!r}: span [{lo},{hi}]; expected [{base},{base + len(command) - 1}], the command "
            f"after the {base}-char compiled prefix"
        )
        assert (code, msg) == ("MalformedQueryException", (
            f"{what} ([{lo},{hi}]) (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            f"Request ID: {rid}; Proxy: null)"
        )), f"{command!r}: unexpected refusal {got_what!r} in {msg!r}"

        # The same command behind another one: the span moves by exactly the leading text.
        code2, msg2 = _refused(logs, group, window, lead + command)
        _, lo2, hi2, rid2 = _span_of(msg2)
        assert (code2, msg2) == ("MalformedQueryException", (
            f"{what} ([{lo + len(lead)},{hi + len(lead)}]) (Service: AWSLogs; Status Code: 400; "
            f"Error Code: MalformedQueryException; Request ID: {rid2}; Proxy: null)"
        )), f"{lead + command!r}: expected the span shifted by {len(lead)}, got {(code2, msg2)!r}"
        refused += [command, lead + command]

    # No refused text ever became a query: DescribeQueries lists each started query as its compiled
    # text, so the control's compiled text is listed and no refusal's is.
    def _listed():
        seen = []
        token = None
        while True:
            kw = {"logGroupName": group, "maxResults": 100}
            if token:
                kw["nextToken"] = token
            page = logs.describe_queries(**kw)
            seen += [q["queryString"] for q in page["queries"]]
            token = page.get("nextToken")
            if not token:
                return seen

    end = time.monotonic() + _wait_s(ctx, 60.0)
    listed = _listed()
    while _stored(group, window, good) not in listed:
        assert time.monotonic() < end, f"control query never listed by DescribeQueries; saw {listed!r}"
        time.sleep(2)
        listed = _listed()
    leaked = [s for s in listed if s in {_stored(group, window, r) for r in refused}]
    assert not leaked, f"refused queries were started: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
