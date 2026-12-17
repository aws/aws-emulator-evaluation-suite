"""insights-ispresent-expression-or-unclosed-argument-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-ispresent-expression-or-unclosed-argument-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_SUFFIX = re.compile(
    r" \(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
    r"Request ID: ([0-9a-f-]{36}); Proxy: null\)$"
)


def _budget(ctx, ceiling: float = 240.0) -> float:
    """Seconds one wait may use: the check's remaining time less a teardown margin."""
    left = ctx.time_left()
    return ceiling if left is None else max(20.0, min(ceiling, left - 45.0))


def _undo_group(logs, group: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _prefix_length(group: str, window) -> int:
    """Length of the source-and-window header a submitted query is compiled behind."""
    return len(f'SOURCE "{group}" START={window[0] * 1000} END={window[1] * 1000 + 999} | ')


def _refused(logs, group: str, window, text: str):
    """(code, message) of a StartQuery refusal; a started query is stopped and fails the check."""
    try:
        qid = logs.start_query(logGroupNames=[group], startTime=window[0], endTime=window[1],
                               queryString=text)["queryId"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    logs.stop_query(queryId=qid)
    raise AssertionError(f"StartQuery accepted {text!r} as a query; it must be refused")


def _with_suffix(body: str, message: str) -> str:
    """``body`` followed by the service's refusal suffix, taking only the request id from ``message``."""
    found = _SUFFIX.search(message)
    rid = found.group(1) if found else "<no request id>"
    return (f"{body} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            f"Request ID: {rid}; Proxy: null)")


def _ran(logs, group: str, window, text: str):
    """(queryId, rows) of a query that completed; rows as {field: value} without @ptr."""
    qid = logs.start_query(logGroupNames=[group], startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    stop = time.monotonic() + 60
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            break
        assert time.monotonic() < stop, f"{text!r} still {res['status']!r} after 60s"
        time.sleep(1)
    assert res["status"] == "Complete", f"{text!r} ended {res['status']!r}"
    return qid, [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in res["results"]]


def _listed(logs, group: str) -> list:
    """Every (queryId, queryString) DescribeQueries reports for the group."""
    out, token = [], None
    while True:
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        out.extend((q["queryId"], q.get("queryString", "")) for q in page.get("queries", []))
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ispresent() takes a field: an arithmetic or function argument is refused as a query that cannot be
    compiled, an unclosed or trailing-comma call at its exact position, and nothing starts; the bare
    and parenthesized field forms run and keep only the events carrying the field.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqpresent-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName="probe")

    at = int(time.time() * 1000) - 60_000
    put = logs.put_log_events(logGroupName=group, logStreamName="probe", logEvents=[
        {"timestamp": at, "message": json.dumps({"k": "carries", "a": 3})},
        {"timestamp": at + 1, "message": json.dumps({"k": "lacks", "b": 1})},
    ])
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"
    now = int(time.time())
    window = (now - 1800, now + 300)
    head = _prefix_length(group, window)

    uncompilable = ["filter ispresent(a * 2)", "filter ispresent(abs(a))"]
    unclosed = "filter ispresent(a"
    trailing = "filter ispresent(a,)"
    for text in uncompilable:
        code, message = _refused(logs, group, window, text)
        assert (code, message) == ("MalformedQueryException", _with_suffix("Query cannot be compiled", message)), (
            f"{text!r} was refused with {(code, message)!r}"
        )
    code, message = _refused(logs, group, window, unclosed)
    body = f"unexpected symbol found <EOF> at line 1 and position {head + len(unclosed)}"
    assert (code, message) == ("MalformedQueryException", _with_suffix(body, message)), (
        f"{unclosed!r} was refused with {(code, message)!r}, expected {body!r}"
    )
    code, message = _refused(logs, group, window, trailing)
    body = f"unexpected symbol found ) at line 1 and position {head + trailing.index(',)') + 1}"
    assert (code, message) == ("MalformedQueryException", _with_suffix(body, message)), (
        f"{trailing!r} was refused with {(code, message)!r}, expected {body!r}"
    )

    # Ingestion is asynchronous: wait until both events are searchable before grading the controls.
    deadline = time.monotonic() + _budget(ctx)
    while True:
        _, everything = _ran(logs, group, window, "fields k | sort k asc")
        if len(everything) == 2:
            break
        assert time.monotonic() < deadline, f"only {everything!r} became searchable before the deadline"
        time.sleep(2)

    controls = ["filter ispresent(a) | fields k", "filter ispresent((a)) | fields k"]
    started = []
    for text in controls:
        qid, rows = _ran(logs, group, window, text)
        started.append(qid)
        assert [r.get("k") for r in rows] == ["carries"], f"{text!r} returned {rows!r}, expected only 'carries'"

    stop = time.monotonic() + _budget(ctx, 60.0)
    while True:
        listed = _listed(logs, group)
        if set(started) <= {qid for qid, _ in listed}:
            break
        assert time.monotonic() < stop, f"DescribeQueries never listed every control query; it lists {listed!r}"
        time.sleep(2)
    refused = uncompilable + [unclosed, trailing]
    leaked = [s for _, s in listed if any(s == text or s.endswith("| " + text) for text in refused)]
    assert leaked == [], f"a refused query was registered on the group: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
