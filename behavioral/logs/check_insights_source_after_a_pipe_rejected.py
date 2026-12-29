"""insights-source-after-a-pipe-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-source-after-a-pipe-rejected"
GROUP = "insights-query"
SERVICES = ["logs"]

_ENDED = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
_NOT_SELECTED = ("ValidationException", "No log groups were found for the query.")


def _as_sent(core: str, raw: str) -> str:
    """``core`` with the suffix the service appends to it; the request id is taken from ``raw``."""
    mark = "; Request ID: "
    k = raw.rfind(mark)
    rid = raw[k + len(mark):k + len(mark) + 36] if k >= 0 else "<unset>"
    return (f"{core} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            f"Request ID: {rid}; Proxy: null)")


def _must_refuse(logs, request: dict) -> tuple[str, str]:
    """The (code, message) StartQuery refuses ``request`` with; a started query is stopped and fails."""
    try:
        opened = logs.start_query(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    try:  # a short query may already have ended on its own
        logs.stop_query(queryId=opened["queryId"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidParameterException":
            raise
    raise AssertionError(f"StartQuery accepted {request['queryString']!r}: {opened['queryId']}")


def _wait_rows(logs, query_id: str, *, within_s: float = 90.0) -> list[dict]:
    """Rows of ``query_id`` once it ends, which must be Complete."""
    stop = time.monotonic() + within_s
    while True:
        out = logs.get_query_results(queryId=query_id)
        if out["status"] in _ENDED:
            assert out["status"] == "Complete", f"query ended {out['status']!r}: {out!r}"
            return [{c["field"]: c["value"] for c in r} for r in out["results"]]
        assert time.monotonic() < stop, f"query still {out['status']!r} after {within_s}s"
        time.sleep(1.0)


def _texts_naming(logs, name: str, ctx) -> list[str]:
    """Query strings DescribeQueries lists for the Region that mention ``name``, every page read."""
    hits, more = [], {}
    while True:
        page = logs.describe_queries(maxResults=1000, **more)
        hits += [q.get("queryString", "") for q in page.get("queries", [])
                 if name in q.get("queryString", "")]
        left = ctx.time_left()
        if not page.get("nextToken") or (left is not None and left < 30):
            return hits
        more = {"nextToken": page["nextToken"]}


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SOURCE selects log groups only as a query's first command: placed after a pipe it is refused
    at StartQuery and never registered, while the same clause leading the query counts the events.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Source.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-srcpipe-")
    stream = "lines"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _clear(name=group):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_clear)
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    lines = [f"line {i} of the batch" for i in range(4)]
    first_ms = int(time.time() * 1000) - 45_000
    logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[
        {"timestamp": first_ms + i * 600, "message": text} for i, text in enumerate(lines)
    ])
    span = {"startTime": first_ms // 1000 - 20, "endTime": first_ms // 1000 + 150}

    selector = f"SOURCE logGroups(namePrefix: ['{group}'])"
    leading = f"{selector} | stats count(*) as n"
    # A new group and its events reach SOURCE selection after a delay; until then StartQuery
    # answers that no log group matched, or the count is short.
    want = [{"n": str(len(lines))}]
    rows, pause, until = None, 1.0, time.monotonic() + 180
    while True:
        try:
            qid = logs.start_query(**span, queryString=leading)["queryId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message", "")) != _NOT_SELECTED:
                raise
        else:
            rows = _wait_rows(logs, qid)
            if rows == want:
                break
        if time.monotonic() > until:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    assert rows == want, f"{leading!r} never counted every event: last rows {rows!r}"

    trailing = f"stats count(*) as n | {selector}"
    code, message = _must_refuse(logs, {**span, "queryString": trailing})
    core = ("Invalid syntax while using query definition snippets: "
            "unexpected symbol found stats at line 1 and position 0")
    assert (code, message) == ("MalformedQueryException", _as_sent(core, message)), (
        f"{trailing!r} answered {code!r} {message!r}")

    # Only the leading form was registered as a query.
    # A started query reaches DescribeQueries after a short delay; poll until it is listed.
    listed_by = time.monotonic() + 60
    while True:
        listed = _texts_naming(logs, group, ctx)
        if any(t.startswith(selector) for t in listed) or time.monotonic() > listed_by:
            break
        time.sleep(2.0)
    assert any(t.startswith(selector) for t in listed), (
        f"the accepted SOURCE query is not in DescribeQueries: {listed!r}")
    assert not any(trailing in t for t in listed), f"refused query in DescribeQueries: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
