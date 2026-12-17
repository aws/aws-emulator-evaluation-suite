"""insights-isempty-unbalanced-call-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-isempty-unbalanced-call-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_TERMINAL = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
# A client may append its own status tail to the service's message; strip it when present.
_TAIL = re.compile(r" \(Service: [^()]*; Status Code: \d+; Error Code: [^()]*\)$")


def _drop_on_exit(undo, *gone_codes: str):
    """Cleanup that tolerates only the resource's own not-found codes and raises on anything else."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _refusal(logs, group: str, window, text: str):
    """(code, message without any client-added tail) of a refused StartQuery; acceptance fails the check."""
    try:
        started = logs.start_query(logGroupNames=[group], startTime=window[0], endTime=window[1],
                                   queryString=text)
    except ClientError as exc:
        return exc.response["Error"]["Code"], _TAIL.sub("", exc.response["Error"]["Message"])
    logs.stop_query(queryId=started["queryId"])
    raise AssertionError(f"StartQuery accepted the malformed query {text!r}: {started!r}")


def _rows_once(logs, group: str, window, text: str, budget: float) -> list[dict]:
    qid = logs.start_query(logGroupNames=[group], startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    stop = time.monotonic() + budget
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _TERMINAL:
            break
        assert time.monotonic() < stop, f"{text!r} still {res['status']!r} when its wait ran out"
        time.sleep(1)
    assert res["status"] == "Complete", f"{text!r} finished as {res['status']!r}"
    return [{f["field"]: f["value"] for f in r if f["field"] != "@ptr"} for r in res["results"]]


def _group_queries(logs, group: str) -> list[str]:
    texts, token = [], None
    while True:
        kw = {"logGroupName": group, "maxResults": 100}
        if token:
            kw["nextToken"] = token
        page = logs.describe_queries(**kw)
        texts += [q["queryString"] for q in page["queries"]]
        token = page.get("nextToken")
        if not token:
            return texts


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartQuery refuses an isempty() call left open, closed twice or given a trailing comma, naming
    the offending token's position in the compiled query, and starts none of them; the same call
    wrapped in redundant parentheses runs and returns 1 for a missing or empty field and 0 otherwise."""
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqopen-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_on_exit(lambda: logs.delete_log_group(logGroupName=group),
                                 "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="feed")
    records = [{"k": 1, "note": "set"}, {"k": 2, "note": ""}, {"k": 3}]
    first = int(time.time() * 1000) - 45_000
    put = logs.put_log_events(
        logGroupName=group, logStreamName="feed",
        logEvents=[{"timestamp": first + i * 200, "message": json.dumps(r)} for i, r in enumerate(records)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events rejected: {put['rejectedLogEventsInfo']!r}"

    now = int(time.time())
    window = (now - 1200, now + 300)
    # AWS compiles a query as a source clause naming the group and the millisecond window, then the
    # text; positions in a refusal count from the start of that compiled string.
    head = f'SOURCE "{group}" START={window[0] * 1000} END={window[1] * 1000 + 999} | '

    neighbour = "fields k, isempty((note)) as blank | sort k asc"
    want = [{"k": "1", "blank": "0"}, {"k": "2", "blank": "1"}, {"k": "3", "blank": "1"}]
    left = ctx.time_left()
    budget = 120.0 if left is None else max(20.0, min(120.0, left - 60.0))
    stop = time.monotonic() + budget
    rows = _rows_once(logs, group, window, neighbour, budget)
    while len(rows) < len(want) and time.monotonic() < stop:
        time.sleep(2)  # ingested events become queryable after a short delay; re-run until all are
        rows = _rows_once(logs, group, window, neighbour, budget)
    assert rows == want, f"{neighbour!r} returned {rows!r}; expected {want!r}"

    unclosed = "fields k, isempty(note as blank"
    doubled = "fields k, isempty(note)) as blank"
    eof = "filter isempty(note"
    trailing = "fields k, isempty(note,) as blank"
    cases = [
        (unclosed, f"unexpected symbol found as at line 1 and position {len(head) + unclosed.index(' as') + 1}"),
        (doubled, f"unexpected symbol found ) at line 1 and position {len(head) + doubled.index('))') + 1}"),
        (eof, f"unexpected symbol found <EOF> at line 1 and position {len(head) + len(eof)}"),
        # A comma before the closing parenthesis counts as a second, empty argument.
        (trailing, f"Too Many Arguments ([{len(head)},{len(head) + len(trailing) - 1}])"),
    ]
    for text, message in cases:
        got = _refusal(logs, group, window, text)
        assert got == ("MalformedQueryException", message), (
            f"{text!r}: expected {('MalformedQueryException', message)!r}, got {got!r}"
        )

    stop = time.monotonic() + 60.0
    listed = _group_queries(logs, group)
    while head + neighbour not in listed:
        assert time.monotonic() < stop, f"the accepted query never listed; DescribeQueries had {listed!r}"
        time.sleep(2)
        listed = _group_queries(logs, group)
    started = [t for t in listed if t in {head + text for text, _ in cases}]
    assert started == [], f"refused queries appear among the group's queries: {started!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
