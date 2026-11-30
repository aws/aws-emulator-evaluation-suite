"""insights-jsonparse-argument-count-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-jsonparse-argument-count-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_TAIL = re.compile(
    r"^(?P<body>.*) \(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
    r"Request ID: (?P<rid>[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}); Proxy: null\)$"
)
_RANGE = re.compile(r"^(?P<label>[A-Za-z ]+) \(\[(?P<a>\d+),(?P<b>\d+)\]\)$")
_FINAL = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}


def _undo(fn, *absent: str):
    """Teardown raising every failure but the listed not-found codes."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _bounded(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    return ceiling if left is None else max(15.0, min(ceiling, left - 30.0))


def _compiled(group: str, span, text: str) -> str:
    """The text AWS compiles a query into and DescribeQueries lists: source, window, then the query."""
    return f'SOURCE "{group}" START={span[0] * 1000} END={span[1] * 1000 + 999} | {text}'


def _refusal(logs, group: str, span, text: str):
    """(code, message) of a refused StartQuery; an accepted query is stopped and fails the check."""
    a, b = span
    try:
        qid = logs.start_query(logGroupNames=[group], startTime=a, endTime=b, queryString=text)["queryId"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    logs.stop_query(queryId=qid)
    raise AssertionError(f"StartQuery started {text!r} as {qid!r}; it must be refused")


def _parts(message: str):
    tail = _TAIL.match(message)
    assert tail, f"message lacks the service suffix: {message!r}"
    rng = _RANGE.match(tail["body"])
    assert rng, f"message names no [start,end] range: {tail['body']!r}"
    return rng["label"], int(rng["a"]), int(rng["b"]), tail["rid"]


def _results(logs, group: str, span, text: str, budget: float):
    a, b = span
    qid = logs.start_query(logGroupNames=[group], startTime=a, endTime=b, queryString=text)["queryId"]
    stop = time.monotonic() + budget
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _FINAL:
            break
        assert time.monotonic() < stop, f"{text!r} still {got['status']!r} after {budget:.0f}s"
        time.sleep(1)
    assert got["status"] == "Complete", f"{text!r} ended {got['status']!r}"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in got["results"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """jsonParse() with no argument or two is refused at StartQuery with Too Few / Too Many Arguments over
    the offending command and starts no query; with one argument a JSON object string becomes a map
    whose keys dot-access reads, and a non-JSON string yields no value."""
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqjson-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="w")
    start = int(time.time() * 1000) - 75_000
    records = [
        {"i": 1, "raw": json.dumps({"size": "small", "deep": {"x": "y"}})},
        {"i": 2, "raw": "plain words"},
        {"i": 3, "raw": json.dumps({"size": "large"})},
    ]
    out = logs.put_log_events(
        logGroupName=group, logStreamName="w",
        logEvents=[{"timestamp": start + k * 250, "message": json.dumps(r)} for k, r in enumerate(records)],
    )
    assert not out.get("rejectedLogEventsInfo"), f"events rejected: {out['rejectedLogEventsInfo']!r}"

    t = int(time.time())
    span = (t - 1800, t + 120)
    legal = "fields i, jsonParse(raw) as m | fields m.size as sz, m.deep.x as dx | sort i asc"
    expect = [
        {"i": "1", "sz": "small", "dx": "y"},
        {"i": "2"},
        {"i": "3", "sz": "large"},
    ]
    budget = _bounded(ctx, 150.0)
    stop = time.monotonic() + budget
    rows = _results(logs, group, span, legal, budget)
    while len(rows) < len(expect) and time.monotonic() < stop:
        time.sleep(2)  # events become queryable shortly after ingestion
        rows = _results(logs, group, span, legal, budget)
    trimmed = [{k: v for k, v in r.items() if k != "m"} for r in rows]
    assert trimmed == expect, f"{legal!r} returned {rows!r}; expected {expect!r} beside the map"

    prefix = "fields i | "
    # A refusal's range is an offset into the compiled text, where the submitted query starts at `head`.
    head = len(_compiled(group, span, ""))
    refusals = []
    for cmd, label in (("fields jsonParse() as m", "Too Few Arguments"),
                       ("fields jsonParse(raw, i) as m", "Too Many Arguments")):
        code, msg = _refusal(logs, group, span, cmd)
        assert code == "MalformedQueryException", f"{cmd!r}: expected MalformedQueryException, got {code!r} {msg!r}"
        _, a, b, rid = _parts(msg)
        assert (a, b) == (head, head + len(cmd) - 1), (
            f"{cmd!r}: range [{a},{b}]; expected [{head},{head + len(cmd) - 1}], the command after the "
            f"{head}-char compiled prefix"
        )
        assert (code, msg) == ("MalformedQueryException", (
            f"{label} ([{a},{b}]) (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            f"Request ID: {rid}; Proxy: null)"
        )), f"{cmd!r}: expected {label!r}, got {msg!r}"

        code2, msg2 = _refusal(logs, group, span, prefix + cmd)
        rid2 = _parts(msg2)[3]
        shifted = f"([{a + len(prefix)},{b + len(prefix)}])"
        assert (code2, msg2) == ("MalformedQueryException", (
            f"{label} {shifted} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            f"Request ID: {rid2}; Proxy: null)"
        )), f"{prefix + cmd!r}: expected {label} {shifted}, got {(code2, msg2)!r}"
        refusals += [cmd, prefix + cmd]

    # DescribeQueries lists a started query by its compiled text; only the control's appears.
    def queries():
        found, nxt = [], None
        while True:
            page = logs.describe_queries(logGroupName=group, maxResults=100, **({"nextToken": nxt} if nxt else {}))
            found.extend(q["queryString"] for q in page["queries"])
            nxt = page.get("nextToken")
            if not nxt:
                return found

    stop = time.monotonic() + _bounded(ctx, 60.0)
    seen = queries()
    while _compiled(group, span, legal) not in seen:
        assert time.monotonic() < stop, f"DescribeQueries never listed the control query; saw {seen!r}"
        time.sleep(2)
        seen = queries()
    started = [s for s in seen if s in {_compiled(group, span, r) for r in refusals}]
    assert not started, f"a refused query was started: {started!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
