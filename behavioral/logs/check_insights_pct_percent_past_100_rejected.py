"""insights-pct-percent-past-100-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-pct-percent-past-100-rejected"
GROUP = "insights-query"
SERVICES = ["logs"]

_TERMINAL = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _malformed(text: str, raw: str) -> str:
    """The full MalformedQueryException message for ``text``; the request id is lifted from ``raw``."""
    marker = "; Request ID: "
    at = raw.rfind(marker)
    rid = raw[at + len(marker):at + len(marker) + 36] if at >= 0 else "<absent>"
    return (f"{text} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            f"Request ID: {rid}; Proxy: null)")


def _refused(logs, request):
    """What StartQuery raised for ``request``; acceptance stops the query and fails the check."""
    try:
        out = logs.start_query(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    logs.stop_query(queryId=out["queryId"])
    raise AssertionError(f"query {request['queryString']!r} was accepted: {out!r}")


def _rows(logs, request, *, budget_s=90.0):
    """Rows of one completed query, as field->value maps."""
    qid = logs.start_query(**request)["queryId"]
    deadline = time.monotonic() + budget_s
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _TERMINAL:
            assert got["status"] == "Complete", f"{request['queryString']!r} -> {got!r}"
            return [{f["field"]: f["value"] for f in r} for r in got["results"]]
        assert time.monotonic() < deadline, f"{request['queryString']!r} stuck at {got['status']!r}"
        time.sleep(1.5)


def _queries_of(logs, group):
    """Query strings DescribeQueries holds for ``group``, across every page."""
    out, kwargs = [], {"logGroupName": group}
    while True:
        page = logs.describe_queries(**kwargs)
        out.extend(q.get("queryString") for q in page.get("queries", []))
        if not page.get("nextToken"):
            return out
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """pct() takes a percent from 0 to 100: 101 is refused at StartQuery naming the literal and its
    span, while 100, 0 and 50 answer the maximum, minimum and median of the field.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-pctrange-")
    stream = "latency"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _remove(name=group):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_remove)
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    samples = [42, 8, 64, 15, 3, 57, 21]
    first_ms = int(time.time() * 1000) - 90_000
    logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[
        {"timestamp": first_ms + i * 1000, "message": json.dumps({"ms": v, "op": "read"})}
        for i, v in enumerate(samples)
    ])
    start_s, end_s = first_ms // 1000 - 30, first_ms // 1000 + 240
    base = {"logGroupNames": [group], "startTime": start_s, "endTime": end_s}

    # New events become queryable eventually; wait until all of them are counted.
    want = [{"n": str(len(samples))}]
    pause, deadline = 2.0, time.monotonic() + 120
    while True:
        counted = _rows(logs, {**base, "queryString": "stats count(*) as n"})
        if counted == want:
            break
        if time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    assert counted == want, f"never saw every event: {counted!r}"

    edges = "stats pct(ms, 100) as top, pct(ms, 0) as bottom, pct(ms, 50) as mid"
    got = _rows(logs, {**base, "queryString": edges})
    ordered = sorted(samples)
    expected = [{"top": str(ordered[-1]), "bottom": str(ordered[0]),
                 "mid": str(ordered[len(ordered) // 2])}]
    assert got == expected, f"pct at 100/0/50 gave {got!r}, expected {expected!r}"

    past = "stats pct(ms, 101) as top"
    code, message = _refused(logs, {**base, "queryString": past})
    # Positions count over the query as the service rewrites it, behind its source clause.
    source = f'SOURCE "{group}" START={start_s * 1000} END={end_s * 1000 + 999} | '
    first = len(source) + past.index("101")
    text = f"Expression is invalid: 101L ([{first},{first + 2}])"
    assert (code, message) == ("MalformedQueryException", _malformed(text, message)), (
        f"pct(ms, 101) answered {code!r} {message!r}; expected text {text!r}")

    # The refused query was never registered against the group; the accepted one was.
    texts = _queries_of(logs, group)
    assert source + edges in texts, f"accepted query missing from DescribeQueries: {texts!r}"
    assert source + past not in texts, f"refused query listed by DescribeQueries: {texts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
