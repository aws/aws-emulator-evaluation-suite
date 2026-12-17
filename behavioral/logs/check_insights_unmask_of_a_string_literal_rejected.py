"""insights-unmask-of-a-string-literal-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-unmask-of-a-string-literal-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_TRAILER = re.compile(
    r" \(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
    r"Request ID: ([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}); Proxy: null\)$"
)


def _gone_ok(undo, *absent_codes):
    """Cleanup wrapper: a delete failing with anything but ``absent_codes`` raises."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _engine_request_id(message: str) -> str:
    """The query engine's request id inside a MalformedQueryException trailer, or "" if absent."""
    found = _TRAILER.search(message)
    return found.group(1) if found else ""


def _refusal(logs, **request):
    """(code, message, request id) StartQuery refused ``request`` with; acceptance fails the check."""
    try:
        started = logs.start_query(**request)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], _engine_request_id(err["Message"])
    logs.stop_query(queryId=started["queryId"])
    raise AssertionError(f"StartQuery took {request['queryString']!r} and started {started!r}")


def _finished_rows(logs, qid, budget_s=90.0):
    """Rows of query ``qid`` as field->value maps once it is Complete; @ptr dropped."""
    deadline = time.monotonic() + budget_s
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] not in ("Scheduled", "Running"):
            assert got["status"] == "Complete", f"query finished {got['status']!r}, not Complete"
            return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in got["results"]]
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {got['status']!r} after {budget_s}s")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """unmask() takes a log field: a quoted string literal is refused as a query that cannot be
    compiled and starts nothing, while unmask(@message) on the same group returns each event's text.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Unmask.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-unmask-lit-")
    batch = ctx.unique_name("b")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="orders")
    texts = [json.dumps({"batch": batch, "order": n, "note": f"line {n}"}) for n in range(1, 5)]
    now_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group, logStreamName="orders",
        logEvents=[{"timestamp": now_ms + i, "message": t} for i, t in enumerate(texts)],
    )
    window = {"logGroupName": group, "startTime": now_ms // 1000 - 300, "endTime": now_ms // 1000 + 300}

    # Fresh events become queryable after a delay; the neighbour is retried until it sees all four.
    neighbour = f"filter batch = '{batch}' | fields unmask(@message) as plain"
    for _ in range(20):
        rows = _finished_rows(logs, logs.start_query(queryString=neighbour, **window)["queryId"])
        if len(rows) == len(texts):
            break
        time.sleep(2)
    plain = sorted(r.get("plain") for r in rows)
    assert plain == sorted(texts), f"unmask(@message) gave {plain!r}, expected the seeded texts {sorted(texts)!r}"

    literal = "fields unmask('order text') as plain"
    code, message, rid = _refusal(logs, queryString=literal, **window)
    want = (
        "Query cannot be compiled (Service: AWSLogs; Status Code: 400; Error Code: "
        f"MalformedQueryException; Request ID: {rid}; Proxy: null)"
    )
    assert (code, message) == ("MalformedQueryException", want), (
        f"unmask of a string literal drew {(code, message)!r}, expected MalformedQueryException {want!r}"
    )

    listed = [
        q.get("queryString", "")
        for page in logs.get_paginator("describe_queries").paginate(logGroupName=group)
        for q in page.get("queries", [])
    ]
    assert any(t.endswith(neighbour) for t in listed), f"the accepted query is not listed: {listed!r}"
    assert not any(t.endswith(literal) for t in listed), f"the refused query was listed: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
