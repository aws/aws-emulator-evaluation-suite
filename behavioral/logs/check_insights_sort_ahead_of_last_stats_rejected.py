"""insights-sort-ahead-of-last-stats-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-sort-ahead-of-last-stats-rejected"
GROUP = "insights-query"
SERVICES = ["logs"]

_DONE = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}


def _with_suffix(text: str, message: str) -> str:
    """``text`` plus the service-detail suffix; only its per-call request id comes from ``message``."""
    _, sep, tail = message.rpartition("; Request ID: ")
    rid = tail[:36] if sep else "<none>"
    return (f"{text} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            f"Request ID: {rid}; Proxy: null)")


def _refusal(logs, **request):
    """``(code, message)`` StartQuery raised; an accepted query is stopped and fails the check."""
    try:
        accepted = logs.start_query(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    logs.stop_query(queryId=accepted["queryId"])
    raise AssertionError(f"StartQuery accepted {request['queryString']!r}: {accepted!r}")


def _finish(logs, request, *, budget_s=90.0):
    """Start one query and poll it to a terminal status, which must be Complete."""
    qid = logs.start_query(**request)["queryId"]
    deadline = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _DONE:
            assert res["status"] == "Complete", f"{request['queryString']!r} ended {res!r}"
            return [{c["field"]: c["value"] for c in row} for row in res["results"]]
        assert time.monotonic() < deadline, f"{request['queryString']!r} still {res['status']!r}"
        time.sleep(1.5)


def _listed_strings(logs, group):
    """Every query string DescribeQueries reports for ``group``."""
    seen, token = [], None
    while True:
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        seen += [q.get("queryString") for q in page.get("queries", [])]
        token = page.get("nextToken")
        if not token:
            return seen


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A sort placed between two stats commands is refused at StartQuery as a compile error, while
    the same sort after the last stats orders the second aggregation's rows ascending.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Sort.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-sortstats-")
    stream = "orders"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _drop_group(name=group):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop_group)
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    amounts = {"north": [7, 11, 5], "south": [40, 2], "west": [9, 9, 9, 9]}
    t0 = int(time.time() * 1000) - 120_000
    events = []
    for region, values in amounts.items():
        for v in values:
            events.append({"region": region, "amount": v})
    logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[
        {"timestamp": t0 + i * 500, "message": json.dumps(e)} for i, e in enumerate(events)
    ])
    window = {"logGroupNames": [group], "startTime": t0 // 1000 - 60,
              "endTime": t0 // 1000 + 300}

    # Fresh events reach the query engine eventually; poll until every one is counted.
    pause, deadline = 2.0, time.monotonic() + 120
    while True:
        rows = _finish(logs, {**window, "queryString": "stats count(*) as n"})
        if rows == [{"n": str(len(events))}]:
            break
        if time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    assert rows == [{"n": str(len(events))}], f"ingested events never all counted: {rows!r}"

    legal = "stats sum(amount) as total by region | stats max(total) as top by region | sort top asc"
    rows = _finish(logs, {**window, "queryString": legal})
    expected = sorted(({"region": r, "top": str(sum(v))} for r, v in amounts.items()),
                      key=lambda row: int(row["top"]))
    assert rows == expected, f"sort after the last stats gave {rows!r}, expected {expected!r}"

    misplaced = "stats sum(amount) as total by region | sort total asc | stats max(total) as top by region"
    code, message = _refusal(logs, **window, queryString=misplaced)
    assert (code, message) == ("MalformedQueryException", _with_suffix(
        "Compile Error - sort or limit must be used after last stats command", message)), (
        f"sort ahead of the last stats answered {code!r} {message!r}")

    # The refused query never became a query of the group; the accepted one did.
    listed = _listed_strings(logs, group)
    assert any(q.endswith("| " + legal) for q in listed), (
        f"DescribeQueries does not list the accepted query: {listed!r}")
    assert not any(q.endswith("| " + misplaced) for q in listed), (
        f"the refused query was registered: {listed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
