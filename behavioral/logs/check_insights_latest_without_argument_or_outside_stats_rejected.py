"""insights-latest-without-argument-or-outside-stats-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-latest-without-argument-or-outside-stats-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_ENVELOPE = re.compile(
    r"^(?P<say>.*) \(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
    r"Request ID: (?P<rid>[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}); Proxy: null\)$"
)
_AT = re.compile(r"^No aggregation function expression allowed: (?P<tok>\S+) \(\[(?P<s>\d+),(?P<e>\d+)\]\)$")
_ENDED = frozenset({"Complete", "Failed", "Cancelled", "Timeout", "Unknown"})


def _cleanup(call, *gone_codes: str):
    """Run ``call``; only the resource's own not-found codes are swallowed."""

    def inner() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return inner


def _cap(ctx, most: float) -> float:
    left = ctx.time_left()
    return most if left is None else max(15.0, min(most, left - 30.0))


def _as_listed(group: str, bounds, q: str) -> str:
    """How AWS compiles ``q`` and DescribeQueries lists it: the source and window ahead of the query."""
    return f'SOURCE "{group}" START={bounds[0] * 1000} END={bounds[1] * 1000 + 999} | {q}'


def _rejects(logs, group: str, bounds, q: str):
    """(code, message) StartQuery refused ``q`` with; starting it stops the query and fails."""
    s, e = bounds
    try:
        qid = logs.start_query(logGroupNames=[group], startTime=s, endTime=e, queryString=q)["queryId"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    logs.stop_query(queryId=qid)
    raise AssertionError(f"StartQuery accepted {q!r} ({qid!r}); it must be refused")


def _envelope(message: str):
    m = _ENVELOPE.match(message)
    assert m, f"message lacks the service suffix: {message!r}"
    return m["say"], m["rid"]


def _answer(logs, group: str, bounds, q: str, budget: float):
    s, e = bounds
    qid = logs.start_query(logGroupNames=[group], startTime=s, endTime=e, queryString=q)["queryId"]
    until = time.monotonic() + budget
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _ENDED:
            break
        assert time.monotonic() < until, f"{q!r} still {got['status']!r} after {budget:.0f}s"
        time.sleep(1)
    assert got["status"] == "Complete", f"{q!r} ended {got['status']!r}"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in got["results"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """latest() with no argument is refused at StartQuery as a query that cannot be compiled, and inside
    fields as an aggregation not allowed there, starting no query; in stats it returns the value of the
    event with the newest @timestamp, whatever the ingestion order or magnitude."""
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqlast-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_cleanup(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    base = int(time.time() * 1000) - 120_000
    # The newest event per kind is sent first and carries the smallest value, so neither ingestion
    # order nor the maximum can stand in for the newest timestamp.
    batches = {
        "early": [(base + 60_000, {"kind": "red", "amt": 2}), (base + 61_000, {"kind": "blue", "amt": 5})],
        "late": [(base, {"kind": "red", "amt": 40}), (base + 1_000, {"kind": "blue", "amt": 70}),
                 (base + 2_000, {"kind": "red", "amt": 90})],
    }
    for stream, events in batches.items():
        logs.create_log_stream(logGroupName=group, logStreamName=stream)
        put = logs.put_log_events(
            logGroupName=group, logStreamName=stream,
            logEvents=[{"timestamp": ts, "message": json.dumps(body)} for ts, body in events],
        )
        assert not put.get("rejectedLogEventsInfo"), f"{stream}: events rejected {put['rejectedLogEventsInfo']!r}"

    t = int(time.time())
    bounds = (t - 1800, t + 120)
    legal = "stats latest(amt) as newest, count() as n by kind | sort kind asc"
    expect = [{"kind": "blue", "newest": "5", "n": "2"}, {"kind": "red", "newest": "2", "n": "3"}]
    budget = _cap(ctx, 150.0)
    until = time.monotonic() + budget
    rows = _answer(logs, group, bounds, legal, budget)
    while rows != expect and time.monotonic() < until:
        time.sleep(2)  # wait until every ingested event is visible to the query
        rows = _answer(logs, group, bounds, legal, budget)
    assert rows == expect, f"{legal!r} returned {rows!r}; expected {expect!r}"

    empty = "stats latest() as newest by kind"
    code, msg = _rejects(logs, group, bounds, empty)
    assert code == "MalformedQueryException", f"{empty!r}: expected MalformedQueryException, got {code!r} {msg!r}"
    rid = _envelope(msg)[1]
    assert (code, msg) == ("MalformedQueryException", (
        "Query cannot be compiled (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
        f"Request ID: {rid}; Proxy: null)"
    )), f"{empty!r}: unexpected refusal {msg!r}"

    misplaced = "fields latest(amt) as newest"
    code, msg = _rejects(logs, group, bounds, misplaced)
    assert code == "MalformedQueryException", f"{misplaced!r}: expected MalformedQueryException, got {code!r} {msg!r}"
    say, rid = _envelope(msg)
    at = _AT.match(say)
    assert at, f"{misplaced!r}: expected an aggregation-not-allowed refusal with a span, got {say!r}"
    s, e = int(at["s"]), int(at["e"])
    # The refusal names the command with its whitespace removed and spans the command as sent, as an
    # offset into the compiled text, where the submitted query starts after the source and window.
    squeezed = misplaced.replace(" ", "")
    first = len(_as_listed(group, bounds, ""))
    assert (s, e) == (first, first + len(misplaced) - 1), (
        f"span [{s},{e}]; expected [{first},{first + len(misplaced) - 1}], the command after the "
        f"{first}-char compiled prefix"
    )
    assert (code, msg) == ("MalformedQueryException", (
        f"No aggregation function expression allowed: {squeezed} ([{s},{e}]) (Service: AWSLogs; "
        f"Status Code: 400; Error Code: MalformedQueryException; Request ID: {rid}; Proxy: null)"
    )), f"{misplaced!r}: unexpected refusal {msg!r}"
    refused = [empty, misplaced]

    # DescribeQueries lists a started query by its compiled text; only the control's appears.
    def listed():
        acc, tok = [], None
        while True:
            kw = {"logGroupName": group, "maxResults": 100}
            if tok:
                kw["nextToken"] = tok
            page = logs.describe_queries(**kw)
            acc += [q["queryString"] for q in page["queries"]]
            tok = page.get("nextToken")
            if not tok:
                return acc

    until = time.monotonic() + _cap(ctx, 60.0)
    seen = listed()
    while _as_listed(group, bounds, legal) not in seen:
        assert time.monotonic() < until, f"DescribeQueries never listed the control query; saw {seen!r}"
        time.sleep(2)
        seen = listed()
    leaked = [x for x in seen if x in {_as_listed(group, bounds, r) for r in refused}]
    assert not leaked, f"refused queries were started: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
