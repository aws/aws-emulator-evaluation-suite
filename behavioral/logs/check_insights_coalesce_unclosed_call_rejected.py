"""insights-coalesce-unclosed-call-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-coalesce-unclosed-call-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_ENDED = frozenset({"Complete", "Failed", "Cancelled", "Timeout", "Unknown"})
# Some clients append a status note to the service's message; it is not part of what AWS returns.
_NOTE = re.compile(r" \(Service: [^()]*; Status Code: \d+; Error Code: [^()]*\)$")


def _undo_unless_missing(undo, *missing: str):
    """Cleanup that ignores only the resource's own not-found codes."""

    def _call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _call


def _rejection(logs, group: str, bounds, text: str):
    """(code, message without any client-added note) for a refused query; a started one fails."""
    try:
        resp = logs.start_query(logGroupNames=[group], startTime=bounds[0], endTime=bounds[1], queryString=text)
    except ClientError as exc:
        return exc.response["Error"]["Code"], _NOTE.sub("", exc.response["Error"]["Message"])
    logs.stop_query(queryId=resp["queryId"])
    raise AssertionError(f"{text!r} started as query {resp['queryId']!r}; StartQuery must refuse it")


def _result(logs, group: str, bounds, text: str, wait_s: float) -> list[dict]:
    qid = logs.start_query(logGroupNames=[group], startTime=bounds[0], endTime=bounds[1], queryString=text)["queryId"]
    limit = time.monotonic() + wait_s
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _ENDED:
            break
        assert time.monotonic() < limit, f"{text!r} still {got['status']!r} at its limit"
        time.sleep(1)
    assert got["status"] == "Complete", f"{text!r} ended {got['status']!r}"
    return [{v["field"]: v["value"] for v in row if v["field"] != "@ptr"} for row in got["results"]]


def _listed(logs, group: str) -> list[str]:
    found, token = [], None
    while True:
        req = {"logGroupName": group, "maxResults": 100}
        if token:
            req["nextToken"] = token
        page = logs.describe_queries(**req)
        found += [q["queryString"] for q in page["queries"]]
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartQuery refuses coalesce() missing its closing parenthesis, before an alias or at the end
    of the query, naming the token found and its position, and starts neither; parenthesised
    arguments are accepted and coalesce yields the first field each event has."""
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqfirst-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo_unless_missing(lambda: logs.delete_log_group(logGroupName=group),
                                        "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="mix")
    lines = [{"r": 1, "primary": "p1", "backup": "b1"}, {"r": 2, "backup": "b2"}, {"r": 3, "primary": "p3"}]
    origin = int(time.time() * 1000) - 40_000
    put = logs.put_log_events(
        logGroupName=group, logStreamName="mix",
        logEvents=[{"timestamp": origin + i * 300, "message": json.dumps(x)} for i, x in enumerate(lines)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events rejected: {put['rejectedLogEventsInfo']!r}"

    now = int(time.time())
    bounds = (now - 1000, now + 200)
    # Refusal positions count from the start of the compiled query, which begins with this clause.
    clause = f'SOURCE "{group}" START={bounds[0] * 1000} END={bounds[1] * 1000 + 999} | '

    legal = "fields r, coalesce((primary), (backup)) as pick | sort r asc"
    want = [{"r": "1", "pick": "p1"}, {"r": "2", "pick": "b2"}, {"r": "3", "pick": "p3"}]
    left = ctx.time_left()
    wait_s = 120.0 if left is None else max(20.0, min(120.0, left - 60.0))
    limit = time.monotonic() + wait_s
    rows = _result(logs, group, bounds, legal, wait_s)
    while len(rows) < len(want) and time.monotonic() < limit:
        time.sleep(2)  # an event becomes queryable a little after PutLogEvents; re-run until all are
        rows = _result(logs, group, bounds, legal, wait_s)
    assert rows == want, f"{legal!r} returned {rows!r}; expected {want!r}"

    before_alias = "fields r, coalesce(primary, backup as pick"
    at_end = "fields r | filter coalesce(primary, backup"
    cases = [
        (before_alias, "unexpected symbol found as at line 1 and position "
                       f"{len(clause) + before_alias.index(' as') + 1}"),
        (at_end, f"unexpected symbol found <EOF> at line 1 and position {len(clause) + len(at_end)}"),
    ]
    for text, message in cases:
        got = _rejection(logs, group, bounds, text)
        assert got == ("MalformedQueryException", message), (
            f"{text!r}: expected {('MalformedQueryException', message)!r}, got {got!r}"
        )

    limit = time.monotonic() + 60.0
    seen = _listed(logs, group)
    while clause + legal not in seen:
        assert time.monotonic() < limit, f"the accepted query never listed; DescribeQueries had {seen!r}"
        time.sleep(2)
        seen = _listed(logs, group)
    started = [s for s in seen if s in {clause + text for text, _ in cases}]
    assert started == [], f"refused queries were started: {started!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
