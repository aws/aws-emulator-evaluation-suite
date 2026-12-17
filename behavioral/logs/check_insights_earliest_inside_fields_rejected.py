"""insights-earliest-inside-fields-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-earliest-inside-fields-rejected"
GROUP = "insights-query"
SERVICES = ["logs"]

_OVER = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is already gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _answer(logs, request: dict, *, budget_s: float = 90.0) -> list[dict]:
    """The rows of one query once it reaches Complete."""
    ident = logs.start_query(**request)["queryId"]
    stop = time.monotonic() + budget_s
    while True:
        reply = logs.get_query_results(queryId=ident)
        if reply["status"] in _OVER:
            assert reply["status"] == "Complete", f"{request['queryString']!r} -> {reply!r}"
            return [{c["field"]: c["value"] for c in row} for row in reply["results"]]
        assert time.monotonic() < stop, f"{request['queryString']!r} hung at {reply['status']!r}"
        time.sleep(1.5)


def _start_error(logs, request: dict):
    """StartQuery's error code, message and request id; a query that starts fails the check."""
    try:
        opened = logs.start_query(**request)
    except ClientError as exc:
        text = exc.response["Error"].get("Message", "")
        # The message names the service's own request id, which differs from the HTTP one.
        inner = re.search(r"; Request ID: ([0-9a-f-]+);", text)
        return exc.response["Error"]["Code"], text, inner.group(1) if inner else "<no id>"
    logs.stop_query(queryId=opened["queryId"])
    raise AssertionError(f"{request['queryString']!r} was started rather than refused: {opened!r}")


def _queries_for(logs, group: str) -> list[str]:
    """All query strings recorded against ``group``, following nextToken."""
    collected, extra = [], {}
    while True:
        page = logs.describe_queries(logGroupName=group, **extra)
        collected.extend(q.get("queryString", "") for q in page.get("queries", []))
        if "nextToken" not in page or not page["nextToken"]:
            return collected
        extra = {"nextToken": page["nextToken"]}


def _until_recorded(logs, group: str, query: str) -> list[str]:
    """The group's query history once it holds ``query``; a bounded poll that raises on timeout."""
    sleep_s = 1.0
    for _ in range(10):
        recorded = _queries_for(logs, group)
        if query in recorded:
            return recorded
        time.sleep(sleep_s)
        sleep_s = min(sleep_s * 1.5, 4.0)
    raise AssertionError(f"history never recorded {query!r}; last {recorded!r}")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """earliest() is allowed only in stats: fields earliest(f) is refused at StartQuery over the
    command's span, while stats earliest(f) answers f of the oldest event, not the smallest f.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-earlyfields-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda name=group: logs.delete_log_group(logGroupName=name),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="builds")

    # In time order; the oldest build number is neither the smallest nor the largest.
    builds = [418, 107, 952, 233]
    start_ms = int(time.time() * 1000) - 90_000
    logs.put_log_events(logGroupName=group, logStreamName="builds", logEvents=[
        {"timestamp": start_ms + i * 1000, "message": json.dumps({"build": b})}
        for i, b in enumerate(builds)])
    a_s, b_s = start_ms // 1000 - 30, start_ms // 1000 + 240
    scope = {"logGroupNames": [group], "startTime": a_s, "endTime": b_s}

    # New events become queryable after ingestion; poll until all are counted.
    whole = [{"n": str(len(builds))}]
    delay = 1.0
    for _ in range(12):
        got = _answer(logs, {**scope, "queryString": "stats count(*) as n"})
        if got == whole:
            break
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)
    assert got == whole, f"the group never counted {whole!r}; last {got!r}"

    allowed = "stats earliest(build) as first_build"
    rows = _answer(logs, {**scope, "queryString": allowed})
    assert rows == [{"first_build": str(builds[0])}], (
        f"{allowed!r} returned {rows!r}; the oldest event carries {builds[0]!r}, "
        f"the minimum is {min(builds)!r}")

    misplaced = "fields earliest(build) as first_build"
    code, message, request_id = _start_error(logs, {**scope, "queryString": misplaced})
    # Offsets count within the query the service rewrites behind its own source clause.
    prelude = f'SOURCE "{group}" START={a_s * 1000} END={b_s * 1000 + 999} | '
    first, last = len(prelude), len(prelude) + len(misplaced) - 1
    detail = ("No aggregation function expression allowed: "
              f"{misplaced.replace(' ', '')} ([{first},{last}])")
    expected = (f"{detail} (Service: AWSLogs; Status Code: 400; Error Code: "
                f"MalformedQueryException; Request ID: {request_id}; Proxy: null)")
    assert (code, message) == ("MalformedQueryException", expected), (
        f"{misplaced!r} answered {code!r} {message!r}; expected {expected!r}")

    recorded = _until_recorded(logs, group, prelude + allowed)
    assert prelude + misplaced not in recorded, f"refused query present in history: {recorded!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
