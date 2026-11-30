"""insights-stddev-second-argument-rejected."""
from __future__ import annotations

import json
import statistics
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-stddev-second-argument-rejected"
GROUP = "insights-query"
SERVICES = ["logs"]

_ENDED = frozenset({"Complete", "Failed", "Cancelled", "Timeout", "Unknown"})


def _expected_message(detail: str, actual: str) -> str:
    """``detail`` wrapped in the service suffix, reusing only the request id ``actual`` carries."""
    _, found, rest = actual.rpartition("Request ID: ")
    request_id = rest[:36] if found else "<missing>"
    return ("%s (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            "Request ID: %s; Proxy: null)" % (detail, request_id))


def _start_refused(logs, request):
    """The error code and message StartQuery answered; success stops the query and fails."""
    try:
        started = logs.start_query(**request)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    logs.stop_query(queryId=started["queryId"])
    raise AssertionError(f"StartQuery took {request['queryString']!r} as valid: {started!r}")


def _complete_rows(logs, request, *, budget_s=90.0):
    """Run one query to completion and return its rows as dicts."""
    query_id = logs.start_query(**request)["queryId"]
    stop_at = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=query_id)
        if res["status"] in _ENDED:
            assert res["status"] == "Complete", f"{request['queryString']!r} finished as {res!r}"
            return [{cell["field"]: cell["value"] for cell in row} for row in res["results"]]
        assert time.monotonic() < stop_at, f"{request['queryString']!r} still {res['status']!r}"
        time.sleep(1.5)


def _group_queries(logs, group):
    """All query strings DescribeQueries lists for ``group``."""
    strings, token = [], None
    while True:
        extra = {"nextToken": token} if token else {}
        page = logs.describe_queries(logGroupName=group, **extra)
        strings += [item.get("queryString") for item in page.get("queries", [])]
        token = page.get("nextToken")
        if token is None:
            return strings


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """stddev() takes one numeric field: a second argument is refused at StartQuery as too many
    arguments over the call's span, while the one-field form answers the population deviation.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-stddevargs-")
    stream = "sizes"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _delete(name=group):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_delete)
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    sizes = [4, 9, 16, 25, 36, 49]
    begin_ms = int(time.time() * 1000) - 60_000
    logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[
        {"timestamp": begin_ms + i * 700, "message": json.dumps({"bytes": b})}
        for i, b in enumerate(sizes)
    ])
    t_from, t_to = begin_ms // 1000 - 20, begin_ms // 1000 + 200
    scope = {"logGroupNames": [group], "startTime": t_from, "endTime": t_to}

    # Ingestion is eventually consistent; wait until the query engine counts every event.
    full = [{"seen": str(len(sizes))}]
    pause, deadline = 2.0, time.monotonic() + 120
    while True:
        seen = _complete_rows(logs, {**scope, "queryString": "stats count(*) as seen"})
        if seen == full:
            break
        if time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    assert seen == full, f"events never all queryable: {seen!r}"

    single = "stats stddev(bytes) as spread"
    rows = _complete_rows(logs, {**scope, "queryString": single})
    assert len(rows) == 1 and set(rows[0]) == {"spread"}, f"stddev(bytes) rows {rows!r}"
    population = statistics.pstdev(sizes)
    sample = statistics.stdev(sizes)
    spread = float(rows[0]["spread"])
    assert abs(spread - population) < 1e-4, (
        f"stddev(bytes) = {spread!r}; population deviation {population!r}, sample {sample!r}")

    doubled = "stats stddev(bytes, 2) as spread"
    code, message = _start_refused(logs, {**scope, "queryString": doubled})
    # The reported span counts over the query behind the source clause the service prepends.
    lead = len(f'SOURCE "{group}" START={t_from * 1000} END={t_to * 1000 + 999} | ')
    span = f"([{lead + doubled.index('stddev')},{lead + len(doubled) - 1}])"
    expected = _expected_message(f"Too Many Arguments {span}", message)
    assert (code, message) == ("MalformedQueryException", expected), (
        f"stddev with two arguments answered {code!r} {message!r}, expected {expected!r}")

    listed = _group_queries(logs, group)
    assert any(q.endswith("| " + single) for q in listed), f"accepted query not listed: {listed!r}"
    assert not any(q.endswith("| " + doubled) for q in listed), f"refused query listed: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
