"""insights-isvalidip-with-two-arguments-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-isvalidip-with-two-arguments-rejected"
GROUP = "insights-grammar"
SERVICES = ["logs"]

_REFUSED = "fields id, isValidIp(addr, addr) as v"
_NEIGHBOUR = "fields id, isValidIp(addr) as v"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected StartQuery to be refused, but it returned {result!r}")


def _query_rows(logs, group: str, start_s: int, end_s: int, text: str, deadline: float) -> tuple:
    """Run one Insights query to Complete; return its id and its rows as field->value dicts."""
    qid = logs.start_query(logGroupNames=[group], startTime=start_s, endTime=end_s,
                           queryString=text)["queryId"]
    while True:
        res = logs.get_query_results(queryId=qid)
        status = res["status"]
        if status == "Complete":
            return qid, [{c["field"]: c["value"] for c in row} for row in res["results"]]
        assert status in ("Scheduled", "Running"), f"query {text!r} ended in status {status!r}"
        assert time.monotonic() < deadline, f"query {text!r} still {status!r} at the deadline"
        time.sleep(1)


def _recorded_queries(logs, group: str) -> list:
    """Every query DescribeQueries lists for the log group, following nextToken."""
    out: list = []
    kwargs: dict = {"logGroupName": group}
    while True:
        page = logs.describe_queries(**kwargs)
        out.extend(page["queries"])
        token = page.get("nextToken")
        if not token:
            return out
        kwargs["nextToken"] = token


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartQuery refuses isValidIp() given two arguments with MalformedQueryException and records
    no query, while the one-argument form over the same events runs and keeps the valid address.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-insights-ipargs-")
    stream = "addresses"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    now_ms = int(time.time() * 1000)
    base = now_ms - 10 * 60_000
    events = [
        {"timestamp": base, "message": json.dumps({"id": "good", "addr": "192.0.2.33"})},
        {"timestamp": base + 1000, "message": json.dumps({"id": "bad", "addr": "192.0.2.330"})},
    ]
    put = logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=events)
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"

    start_s, end_s = base // 1000 - 60, now_ms // 1000 + 60
    deadline = time.monotonic() + max(30.0, _time_left(ctx) - 60.0)

    code, msg = _refusal(lambda: logs.start_query(
        logGroupNames=[group], startTime=start_s, endTime=end_s, queryString=_REFUSED))
    # The message names the argument-count rule and an inclusive span over the whole command;
    # the span is offset by a source clause the service prepends, so only its width is graded.
    # Any parenthesised transport suffix after the rule text is not part of the behavior.
    rule = msg.split(" (Service: ", 1)[0]
    masked = re.sub(r"\[\d+,\d+\]", "[START,END]", rule)
    assert (code, masked) == ("MalformedQueryException", "Too Many Arguments ([START,END])"), (
        f"expected MalformedQueryException 'Too Many Arguments ([START,END])', got {code!r} {msg!r}"
    )
    span = re.fullmatch(r"Too Many Arguments \(\[(\d+),(\d+)\]\)", rule)
    width = int(span.group(2)) - int(span.group(1)) + 1
    assert width == len(_REFUSED), (
        f"refusal span covers {width} characters, expected the {len(_REFUSED)} of the query"
    )

    assert _recorded_queries(logs, group) == [], (
        f"the refused StartQuery still recorded a query: {_recorded_queries(logs, group)!r}"
    )

    # Insights indexes ingested events asynchronously: the control polls until both rows show.
    flags: dict = {}
    control_id = ""
    for attempt in range(10):
        control_id, rows = _query_rows(logs, group, start_s, end_s, _NEIGHBOUR, deadline)
        flags = {r.get("id"): r.get("v") for r in rows}
        if len(flags) == 2 or time.monotonic() > deadline:
            break
        time.sleep(min(2 ** attempt, 10))
    assert flags == {"good": "1", "bad": "0"}, (
        f"{_NEIGHBOUR!r} gave {flags!r}, expected 1 for the valid address and 0 for the bad octet"
    )

    listed = {q["queryId"] for q in _recorded_queries(logs, group)}
    assert control_id in listed, "DescribeQueries does not list the control query that ran"
    texts = {q.get("queryString") for q in _recorded_queries(logs, group)}
    assert _REFUSED not in texts, f"DescribeQueries lists the refused query text: {sorted(texts)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
