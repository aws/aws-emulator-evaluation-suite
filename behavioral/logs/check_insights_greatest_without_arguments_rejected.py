"""insights-greatest-without-arguments-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-greatest-without-arguments-rejected"
GROUP = "insights"
SERVICES = ["logs"]

# AWS counts the span into the query text it rewrites internally, which embeds the log group name;
# it is pinned for this exact query on a group name of the fixed length the check builds.
_REFUSED_QUERY = "fields greatest() as top"
_REFUSED_SPAN = "[86,109]"
_REQUEST = re.compile(r"; Request ID: ([0-9a-f-]{36}); Proxy: null\)$")


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *gone):
    """A cleanup running ``undo()`` that tolerates only the resource's not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartQuery accepted a query AWS refuses and answered {answer!r}")


def _expected_text(message):
    """The full refusal text for the pinned query; only the per-call request id is read back."""
    rid = _REQUEST.search(message or "")
    request = rid.group(1) if rid else "?"
    return (
        f"Too Few Arguments ({_REFUSED_SPAN}) (Service: AWSLogs; Status Code: 400; "
        f"Error Code: MalformedQueryException; Request ID: {request}; Proxy: null)"
    )


def _own_queries(logs, group):
    found, token = [], None
    while True:
        kwargs = {"logGroupName": group}
        if token:
            kwargs["nextToken"] = token
        page = logs.describe_queries(**kwargs)
        found.extend(page["queries"])
        token = page.get("nextToken")
        if not token:
            return found


def _rows_once(logs, group, window, query, deadline):
    qid = logs.start_query(
        logGroupName=group, startTime=window[0], endTime=window[1], queryString=query
    )["queryId"]
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in ("Complete", "Failed", "Cancelled", "Timeout", "Unknown"):
            assert res["status"] == "Complete", f"query {query!r} ended {res['status']!r}"
            return [{f["field"]: f["value"] for f in row} for row in res["results"]]
        if time.monotonic() > deadline:
            raise AssertionError(f"query {query!r} still {res['status']!r} at the deadline")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """greatest() with no argument is refused as MalformedQueryException "Too Few Arguments" and runs
    no query, while greatest with one argument and with three return the largest of the event's values.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-greatest-arity-")
    stream = ctx.unique_name("s-")
    label = ctx.unique_name("g")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    stamp = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": stamp, "message": json.dumps({"lbl": label, "x": 4, "y": 9, "z": 2})}],
    )
    window = (stamp // 1000 - 600, stamp // 1000 + 60)

    code, message = _refusal(
        lambda: logs.start_query(
            logGroupName=group, startTime=window[0], endTime=window[1],
            queryString=_REFUSED_QUERY,
        )
    )
    assert code == "MalformedQueryException", f"greatest() was refused with {code!r}: {message!r}"
    assert message == _expected_text(message), f"greatest() refusal text was {message!r}"
    assert _REQUEST.search(message), f"the refusal carries no request id of the usual shape: {message!r}"
    queries = _own_queries(logs, group)
    assert queries == [], f"the refused query still registered on the group: {queries!r}"

    # The legal neighbours: one argument (the documented minimum) and several.
    query = f'filter lbl = "{label}" | fields greatest(x) as single, greatest(x, y, z) as top'
    deadline = time.monotonic() + max(20.0, min(180.0, _time_left(ctx) - 40.0))
    rows = []
    for _ in range(8):
        rows = _rows_once(logs, group, window, query, deadline)
        if rows or time.monotonic() > deadline:
            break
        time.sleep(2.0)  # the event may not be searchable yet
    assert len(rows) == 1, f"the control query should match the one event, got {rows!r}"
    assert float(rows[0].get("single", "nan")) == 4.0, f"greatest(x) gave {rows[0]!r}"
    assert float(rows[0].get("top", "nan")) == 9.0, f"greatest(x, y, z) gave {rows[0]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
