"""insights-parse-glob-with-fewer-names-than-wildcards-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-parse-glob-with-fewer-names-than-wildcards-rejected"
GROUP = "logs-insights"
SERVICES = ["logs"]

_QID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_DONE = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
_RID = re.compile(r"Request ID: ([0-9a-f-]{36}); Proxy: null\)$")
_PATTERN = "'zone=* load=* ok'"


def _gone_ok(undo):
    """Run ``undo``; only the log group's not-found code means it is already gone."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal(call):
    """(code, message) StartQuery was refused with; a query that starts fails the check."""
    try:
        began = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartQuery was expected to be refused but started {began!r}")


def _service_text(text, message):
    """``text`` with the suffix the service appends, taking only the request id from ``message``."""
    found = _RID.search(message)
    assert found, f"refusal message {message!r} carries no request id suffix"
    return (f"{text} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            f"Request ID: {found.group(1)}; Proxy: null)")


def _start(logs, **request):
    """StartQuery's queryId, checked against its documented UUID form where it is read."""
    qid = logs.start_query(**request)["queryId"]
    assert _QID.fullmatch(qid), f"StartQuery returned queryId {qid!r}, not a UUID"
    return qid


def _finish(ctx, logs, qid):
    """GetQueryResults once the query is terminal; a wait that runs out raises."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    stop = time.monotonic() + max(10.0, min(120.0, left - 30))
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _DONE:
            return got
        assert time.monotonic() < stop, f"query still {got['status']!r} when the wait ran out"
        time.sleep(1)


def _started_texts(logs, group):
    """Every query string DescribeQueries holds for ``group``, across pages."""
    texts, token = [], None
    while True:
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        texts.extend(q.get("queryString", "") for q in page.get("queries", []))
        token = page.get("nextToken")
        if not token:
            return texts


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A glob `parse` binds one name per `*`: naming fewer fields than the pattern has wildcards is
    refused at StartQuery with MalformedQueryException and starts no query, while the same pattern
    with one name per wildcard extracts each field.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Parse.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-pglob-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _gone_ok(lambda: logs.delete_log_group(logGroupName=g)))
    logs.create_log_stream(logGroupName=group, logStreamName="s")
    now_ms = int(time.time() * 1000)
    planted = [("north", "17"), ("south", "42"), ("east", "8")]
    logs.put_log_events(logGroupName=group, logStreamName="s", logEvents=[
        {"timestamp": now_ms + i, "message": f"host up zone={z} load={v} ok"}
        for i, (z, v) in enumerate(planted)])
    window = dict(logGroupNames=[group], startTime=now_ms // 1000 - 300, endTime=now_ms // 1000 + 300)

    # The legal neighbour: one name per wildcard. Ingested events become visible eventually.
    matched = f"parse @message {_PATTERN} as zone, load | sort load desc | display zone, load"
    want = sorted(planted, key=lambda p: -int(p[1]))
    left = ctx.time_left()
    left = 900.0 if left is None else left
    stop = time.monotonic() + max(10.0, min(180.0, left - 120))
    while True:
        got = _finish(ctx, logs, _start(logs, queryString=matched, **window))
        assert got["status"] == "Complete", f"{matched!r} ended {got['status']!r}"
        rows = [({c["field"]: c["value"] for c in r}.get("zone"), {c["field"]: c["value"] for c in r}.get("load"))
                for r in got["results"]]
        if rows == want:
            break
        assert time.monotonic() < stop, f"{matched!r} returned {rows!r}, want {want!r}"
        time.sleep(2)

    clause = f"parse @message {_PATTERN} as zone"
    short = f"{clause} | display zone"
    code, message = _refusal(lambda: logs.start_query(queryString=short, **window))
    # The refusal quotes the clause's tokens run together and spans it, inclusive, in the query as
    # the service rewrites it behind its source and window (the end widened to its last millisecond).
    lead = (f'SOURCE "{group}" START={window["startTime"] * 1000} '
            f'END={window["endTime"] * 1000 + 999} | ')
    tokens = "".join(("parse", "@message", _PATTERN, "as", "zone"))
    text = f"Expression is invalid: {tokens} ([{len(lead)},{len(lead) + len(clause) - 1}])"
    assert (code, message) == ("MalformedQueryException", _service_text(text, message)), (
        f"a glob parse naming 1 field for 2 wildcards was refused with {(code, message)!r}"
    )

    # DescribeQueries holds each query as rewritten behind its source and window, and may trail the
    # starts: wait until the accepted parse is listed.
    stop = time.monotonic() + 60
    while True:
        started = _started_texts(logs, group)
        if any(t.endswith(f"| {matched}") for t in started):
            break
        assert time.monotonic() < stop, f"DescribeQueries never listed the accepted parse: {started!r}"
        time.sleep(2)
    assert not any(t.endswith(f"| {short}") for t in started), f"the refused parse still started a query: {started!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
