"""insights-filter-unterminated-regex-or-dangling-and-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-filter-unterminated-regex-or-dangling-and-rejected"
GROUP = "insights-grammar"
SERVICES = ["logs"]

_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

_ENVELOPE = re.compile(
    r"^(?P<head>.*) \(Service: AWSLogs; Status Code: 400; Error Code: (?P<code>\w+); "
    r"Request ID: [0-9a-f-]+; Proxy: null\)$"
)


def _teardown(undo, *not_found: str):
    """Run ``undo``; a failure other than the resource's own not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused_with(start) -> tuple[str, str]:
    """(code, message before the request envelope) ``start`` fails with; a started query raises."""
    try:
        accepted = start()
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        env = _ENVELOPE.match(message)
        assert env and env["code"] == code, f"{code} message has no request envelope: {message!r}"
        return code, env["head"]
    raise AssertionError(f"StartQuery started a query it must refuse: {accepted!r}")


def _listed(logs, group: str) -> list[str]:
    """The query texts DescribeQueries reports for ``group``, every page."""
    out, token = [], None
    while True:
        kw = {"logGroupName": group, "maxResults": 100}
        if token:
            kw["nextToken"] = token
        page = logs.describe_queries(**kw)
        out += [q["queryString"] for q in page["queries"]]
        token = page.get("nextToken")
        if not token:
            return out


def _result(logs, qid: str) -> list[str]:
    """The ``msg`` column of a finished query, sorted."""
    deadline = time.monotonic() + 60.0
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            break
        assert time.monotonic() < deadline, f"query {qid!r} stayed {res['status']!r}"
        time.sleep(1)
    assert res["status"] == "Complete", f"query ended {res['status']!r}"
    return sorted(c["value"] for row in res["results"] for c in row if c["field"] == "msg")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartQuery refuses a filter whose like regex has no closing slash, and one ending in a dangling
    and, as parse errors at the offending token and starts nothing; the closed forms select rows.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-filter-bad-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="ops")

    events = [
        {"code": 500, "tier": "gold", "msg": "disk full on node7"},
        {"code": 500, "tier": "free", "msg": "disk slow on node2"},
        {"code": 200, "tier": "gold", "msg": "disk ok on node4"},
        {"code": 503, "tier": "gold", "msg": "upstream timeout"},
    ]
    now = int(time.time())
    t = (now - 600) * 1000
    logs.put_log_events(
        logGroupName=group, logStreamName="ops",
        logEvents=[{"timestamp": t + 1000 * i, "message": json.dumps(e)} for i, e in enumerate(events)],
    )
    window = (now - 1800, now + 600)

    def start(text: str):
        return lambda: logs.start_query(
            logGroupName=group, startTime=window[0], endTime=window[1], queryString=text
        )

    regex_ok = "fields msg | filter msg like /disk/"
    and_ok = 'fields msg | filter code = 500 and tier = "gold"'
    stop = time.monotonic() + min(180.0, max(30.0, (ctx.time_left() or 240.0) - 60.0))
    while True:
        qid = start(regex_ok)()["queryId"]
        assert _QUERY_ID.fullmatch(qid), f"StartQuery returned queryId {qid!r}, expected a lowercase UUID"
        disk = _result(logs, qid)
        if disk == ["disk full on node7", "disk ok on node4", "disk slow on node2"]:
            break
        assert time.monotonic() < stop, f"{regex_ok!r} returned {disk!r}"
        time.sleep(2)
    qid = start(and_ok)()["queryId"]
    assert _QUERY_ID.fullmatch(qid), f"StartQuery returned queryId {qid!r}, expected a lowercase UUID"
    both = _result(logs, qid)
    assert both == ["disk full on node7"], f"{and_ok!r} returned {both!r}"

    # DescribeQueries lists each started query as its compiled text, the query after a prefix that
    # names the source and window; refusal positions are offsets into that text.
    seen = []
    until = time.monotonic() + 60.0
    while not any(q.endswith(regex_ok) for q in seen):
        assert time.monotonic() < until, f"DescribeQueries never listed {regex_ok!r}; saw {seen!r}"
        time.sleep(2)
        seen = _listed(logs, group)
    prefix = next(q for q in seen if q.endswith(regex_ok))[: -len(regex_ok)]

    open_regex = "fields msg | filter msg like /disk"
    got = _refused_with(start(open_regex))
    at = len(prefix) + open_regex.index("/disk")
    assert got == (
        "MalformedQueryException", f"token recognition error at: '/disk' at line 1 and position {at}"
    ), f"{open_regex!r} was refused with {got!r}; the compiled prefix is {len(prefix)} characters"

    dangling = "fields msg | filter code = 500 and"
    got = _refused_with(start(dangling))
    assert got == (
        "MalformedQueryException",
        f"unexpected symbol found <EOF> at line 1 and position {len(prefix) + len(dangling)}",
    ), f"{dangling!r} was refused with {got!r}; the compiled prefix is {len(prefix)} characters"

    started = [q for q in _listed(logs, group) if q in (prefix + open_regex, prefix + dangling)]
    assert started == [], f"refused filter queries were listed as started: {started!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
