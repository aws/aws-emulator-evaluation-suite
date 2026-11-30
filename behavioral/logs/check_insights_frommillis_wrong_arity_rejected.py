"""insights-frommillis-wrong-arity-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-frommillis-wrong-arity-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_TERMINAL = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found):
    """Run undo(); only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _refused(call):
    """(code, message) of the ClientError call() raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartQuery accepted a query it should refuse, answering {answer!r}")


def _with_suffix(text, message):
    """text followed by the service's refusal suffix; only its request id is taken from message."""
    rid = re.search(r"Request ID: ([0-9a-f-]{36}); Proxy: null\)$", message or "")
    rid = rid.group(1) if rid else "<missing request id>"
    return (f"{text} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            f"Request ID: {rid}; Proxy: null)")


def _assert_arity_refusal(logs, group, window, query, command, words):
    """The query is refused naming the arity fault, with a span covering exactly the command."""
    code, message = _refused(lambda: logs.start_query(
        logGroupName=group, startTime=window[0], endTime=window[1], queryString=query))
    # The span counts from the service's rewritten query, which puts a source clause naming the
    # group and the millisecond window ahead of the query text.
    source = f'SOURCE "{group}" START={window[0] * 1000} END={window[1] * 1000 + 999} | '
    start = len(source) + query.index(command)
    expected = _with_suffix(f"{words} ([{start},{start + len(command) - 1}])", message)
    assert (code, message) == ("MalformedQueryException", expected), (
        f"query {query!r}: expected {('MalformedQueryException', expected)!r}, "
        f"got {(code, message)!r}")


def _rows(logs, group, window, query, want, deadline):
    """Rerun query until it completes with want rows; ingestion makes a new event visible late."""
    last = None
    while True:
        qid = logs.start_query(logGroupName=group, startTime=window[0], endTime=window[1],
                               queryString=query)["queryId"]
        while True:
            last = logs.get_query_results(queryId=qid)
            if last["status"] in _TERMINAL:
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"query {query!r} still {last['status']!r} at the deadline")
            time.sleep(1.0)
        assert last["status"] == "Complete", f"query {query!r} ended {last['status']!r}"
        if len(last["results"]) == want:
            return [{f["field"]: f["value"] for f in row} for row in last["results"]]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"query {query!r} returned {len(last['results'])} rows, expected {want}: "
                f"{last['results']!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartQuery refuses fromMillis() with no argument or two, naming the arity fault and starting
    no query, while its one-argument form turns epoch milliseconds into a timestamp that round-trips.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-frommillis-")
    stream = "s1"
    marker = ctx.unique_name("mk")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    now = time.time()
    logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[
        {"timestamp": int(now * 1000), "message": json.dumps({"tag": marker, "ms": 1700000000123})},
    ])
    window = (int(now) - 900, int(now) + 300)

    too_few = "fields fromMillis() as t"
    _assert_arity_refusal(logs, group, window, too_few, too_few, "Too Few Arguments")
    too_many = "fields fromMillis(ms, 2) as t"
    _assert_arity_refusal(logs, group, window, f"filter tag = '{marker}' | {too_many}", too_many,
                          "Too Many Arguments")

    started = logs.describe_queries(logGroupName=group).get("queries", [])
    assert started == [], f"a refused query must start nothing, the group lists {started!r}"

    deadline = time.monotonic() + max(30.0, min(150.0, _time_left(ctx) - 60.0))
    rows = _rows(logs, group, window,
                 f"filter tag = '{marker}' | fields toMillis(fromMillis(ms)) as back, "
                 "toMillis(datefloor(fromMillis(ms), 1s)) as floored",
                 1, deadline)
    got = {k: rows[0].get(k) for k in ("back", "floored")}
    assert {k: int(float(v)) for k, v in got.items() if v is not None} == {
        "back": 1700000000123, "floored": 1700000000000}, (
        f"fromMillis(1700000000123): expected back=1700000000123, floored=1700000000000, "
        f"got {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
