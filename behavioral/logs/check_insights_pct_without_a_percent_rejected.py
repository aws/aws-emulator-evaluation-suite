"""insights-pct-without-a-percent-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-pct-without-a-percent-rejected"
GROUP = "insights-query"
SERVICES = ["logs"]

_FINAL_STATES = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _service_text(core: str, received: str) -> str:
    """The full refusal text for ``core``: the suffix the service appends, request id from ``received``."""
    key = "; Request ID: "
    pos = received.rfind(key)
    request_id = received[pos + len(key):pos + len(key) + 36] if pos >= 0 else "<missing>"
    return (f"{core} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            f"Request ID: {request_id}; Proxy: null)")


def _refused_with(logs, **request) -> tuple[str, str]:
    """(code, message) of a StartQuery that must be refused; an accepted one is stopped, then fails."""
    try:
        accepted = logs.start_query(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    try:  # a short query may already have ended on its own
        logs.stop_query(queryId=accepted["queryId"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidParameterException":
            raise
    raise AssertionError(f"{request['queryString']!r} was accepted as query {accepted['queryId']}")


def _complete_rows(logs, *, limit_s: float = 90.0, **request) -> list[dict]:
    """Start one query, wait until it stops, require Complete and return its rows as dicts."""
    query_id = logs.start_query(**request)["queryId"]
    give_up = time.monotonic() + limit_s
    while True:
        state = logs.get_query_results(queryId=query_id)
        if state["status"] in _FINAL_STATES:
            assert state["status"] == "Complete", f"{request['queryString']!r} -> {state!r}"
            return [{cell["field"]: cell["value"] for cell in r} for r in state["results"]]
        assert time.monotonic() < give_up, f"{request['queryString']!r} at {state['status']!r}"
        time.sleep(1.2)


def _registered(logs, group: str) -> list[str]:
    """Query strings DescribeQueries lists against ``group``, all pages."""
    found, more = [], {}
    while True:
        page = logs.describe_queries(logGroupName=group, **more)
        found.extend(q.get("queryString", "") for q in page.get("queries", []))
        token = page.get("nextToken")
        if not token:
            return found
        more = {"nextToken": token}


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """pct() takes its percent as a second argument: stats pct(lat) alone is refused at StartQuery
    and never registered, while pct(lat, 50) over the same events answers their median.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-pctnop-")
    stream = "timings"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _undo(name=group):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_undo)
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    # Mean, maximum, minimum and first-written value all differ from the median.
    latencies = [4, 100, 1, 3, 2]
    begin_ms = int(time.time() * 1000) - 75_000
    logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[
        {"timestamp": begin_ms + i * 900, "message": json.dumps({"lat": v, "path": "/items"})}
        for i, v in enumerate(latencies)
    ])
    from_s, to_s = begin_ms // 1000 - 15, begin_ms // 1000 + 180
    window = {"logGroupNames": [group], "startTime": from_s, "endTime": to_s}

    # Ingested events become visible to queries after a delay; poll until every one counts.
    everything = [{"n": str(len(latencies))}]
    gap, cutoff = 1.0, time.monotonic() + 150
    while True:
        seen = _complete_rows(logs, **window, queryString="stats count(*) as n")
        if seen == everything or time.monotonic() > cutoff:
            break
        time.sleep(gap)
        gap = min(gap * 1.5, 8.0)
    assert seen == everything, f"not every event became queryable: {seen!r}"

    median_query = "stats pct(lat, 50) as p50, pct(lat, 90) as p90"
    got = _complete_rows(logs, **window, queryString=median_query)
    ranked = sorted(latencies)
    want = [{"p50": str(ranked[len(ranked) // 2]), "p90": str(ranked[-1])}]
    assert got == want, f"{median_query!r} gave {got!r}, expected {want!r}"

    bare_query = "stats pct(lat) as p50"
    code, message = _refused_with(logs, **window, queryString=bare_query)
    core = "Query cannot be compiled"
    assert (code, message) == ("MalformedQueryException", _service_text(core, message)), (
        f"{bare_query!r} answered {code!r} {message!r}")

    # The refused query left nothing in the group's query history; the accepted one is there.
    prefix = f'SOURCE "{group}" START={from_s * 1000} END={to_s * 1000 + 999} | '
    # A started query reaches DescribeQueries after a short delay; poll until it is listed.
    listed_by = time.monotonic() + 60
    while True:
        listed = _registered(logs, group)
        if prefix + median_query in listed or time.monotonic() > listed_by:
            break
        time.sleep(2.0)
    assert prefix + median_query in listed, f"accepted query not in DescribeQueries: {listed!r}"
    assert not any(bare_query in q for q in listed), f"refused query in DescribeQueries: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
