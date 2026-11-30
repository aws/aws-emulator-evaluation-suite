"""insights-sorts-first-malformed-use-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-sorts-first-malformed-use-rejected"
GROUP = "insights-functions"
SERVICES = ["logs"]

_RUNNING = ("Scheduled", "Running")
_VALUES = ["item10", "item9", "item2"]
# The trailer CloudWatch Logs appends to every refusal message; only its request id varies.
_TRAILER = re.compile(r" \(Service: AWSLogs; Status Code: 400; Error Code: (\w+); "
                      r"Request ID: ([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}); Proxy: null\)$")


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _gone_ok(undo):
    """Cleanup that treats only ResourceNotFoundException as already deleted."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _do


def _with_trailer(text, code, message):
    """``text`` followed by the service trailer, re-using the request id ``message`` carries."""
    found = _TRAILER.search(message)
    rid = found.group(2) if found else "<missing request id>"
    return f"{text} (Service: AWSLogs; Status Code: 400; Error Code: {code}; Request ID: {rid}; Proxy: null)"


def _refusal(logs, group, window, query):
    """(code, message) StartQuery answered ``query`` with; an accepted query is stopped, then raises."""
    try:
        started = logs.start_query(logGroupNames=[group], startTime=window[0], endTime=window[1],
                                   queryString=query)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    logs.stop_query(queryId=started["queryId"])
    raise AssertionError(f"StartQuery accepted {query!r} (query {started['queryId']}); it must be refused")


def _collect(logs, qid, deadline):
    """Rows of a finished query as dicts without @ptr; raises if it is still running at deadline."""
    while True:
        resp = logs.get_query_results(queryId=qid)
        if resp["status"] not in _RUNNING:
            assert resp["status"] == "Complete", f"query {qid} ended {resp['status']!r}"
            return [{f["field"]: f["value"] for f in r if f["field"] != "@ptr"} for r in resp["results"]]
        if time.monotonic() > deadline:
            raise AssertionError(f"query {qid} still {resp['status']!r} at its deadline")
        time.sleep(1)


def _settled(ctx, logs, group, window, query, ready):
    """Re-run ``query`` until ``ready(rows)``: events reach Insights asynchronously."""
    deadline = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 60))
    while True:
        qid = logs.start_query(logGroupNames=[group], startTime=window[0], endTime=window[1],
                               queryString=query)["queryId"]
        rows = _collect(logs, qid, deadline + 60)
        if ready(rows):
            return rows
        if time.monotonic() > deadline:
            raise AssertionError(f"{query!r} never settled; last rows {rows!r}")
        time.sleep(2)


def _query_strings(logs, group):
    seen = []
    for page in logs.get_paginator("describe_queries").paginate(logGroupName=group):
        seen += [q.get("queryString", "") for q in page["queries"]]
    return seen


def _listed(ctx, logs, group, control):
    """DescribeQueries strings for ``group`` once the accepted ``control`` query is among them."""
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 60))
    while True:
        seen = _query_strings(logs, group)
        if any(s.endswith(control) for s in seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"DescribeQueries never listed the accepted {control!r}; saw {seen!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartQuery refuses sortsFirst with no field, and sortsFirst outside stats, with
    MalformedQueryException and the exact message, starting no query; stats sortsFirst(v) runs.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lq-sfbad-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="vals")
    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="vals", logEvents=[
        {"timestamp": now_ms - 90_000 + i * 1000, "message": json.dumps({"v": v})}
        for i, v in enumerate(_VALUES)])
    window = (now_ms // 1000 - 600, now_ms // 1000 + 60)

    # Positive control first: the legal neighbour of both refused forms.
    control = "stats sortsFirst(v) as first_v, count(*) as n"
    rows = _settled(ctx, logs, group, window, control,
                    lambda r: len(r) == 1 and r[0].get("n") == str(len(_VALUES)))
    assert rows[0].get("first_v") == "item2", f"stats sortsFirst(v) returned {rows!r}, expected item2"

    no_field = "stats sortsFirst() as first_v"
    code, msg = _refusal(logs, group, window, no_field)
    assert (code, msg) == ("MalformedQueryException",
                           _with_trailer("Query cannot be compiled", "MalformedQueryException", msg)), (
        f"{no_field!r}: got {(code, msg)!r}"
    )

    outside = "fields sortsFirst(v) as first_v"
    code, msg = _refusal(logs, group, window, outside)

    # DescribeQueries lists the accepted control, so the refused strings' absence is meaningful.
    seen = _listed(ctx, logs, group, control)
    phantoms = [s for s in seen if s.endswith(no_field) or s.endswith(outside)]
    assert phantoms == [], f"a refused query was recorded as started: {phantoms!r}"

    # The span is in the stored query text, which DescribeQueries shows with the source
    # prefix ahead of the submitted query: it starts after that prefix and covers the whole query.
    stored = next(s for s in seen if s.endswith(control))
    start = len(stored) - len(control)
    squeezed = re.sub(r"\s+", "", outside)
    want = _with_trailer(
        f"No aggregation function expression allowed: {squeezed} ([{start},{start + len(outside) - 1}])",
        "MalformedQueryException", msg)
    assert (code, msg) == ("MalformedQueryException", want), f"{outside!r}: got {(code, msg)!r}, expected {want!r}"

    # The same expression moved back under stats is accepted again.
    rows = _settled(ctx, logs, group, window, "stats sortsFirst(v) as first_v",
                    lambda r: len(r) == 1)
    assert rows == [{"first_v": "item2"}], f"restored stats sortsFirst(v) returned {rows!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
