"""insights-filter-index-function-operand-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-filter-index-function-operand-rejected"
GROUP = "logs-insights"
SERVICES = ["logs"]

_FINAL = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _rm_group(logs, name):
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refused_with(fn):
    """The (code, message) pair of the refusal; a call that succeeds fails the check."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, StartQuery returned {resp!r}")


def _result(ctx, logs, query_id, within_s=120.0):
    left = ctx.time_left()
    end = time.monotonic() + (min(within_s, left - 30) if left else within_s)
    while True:
        res = logs.get_query_results(queryId=query_id)
        if res["status"] in _FINAL:
            return res
        if time.monotonic() > end:
            raise AssertionError(f"query {res['status']!r} after {within_s}s")
        time.sleep(1)


# The compile refusal's message: fixed text around the service suffix's per-request UUID.
_HEAD = ("Query cannot be compiled (Service: AWSLogs; Status Code: 400; "
         "Error Code: MalformedQueryException; Request ID: ")
_TAIL = "; Proxy: null)"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """`filterIndex` names an indexed field compared with `=` or `in`; a function call in its place is
    refused with MalformedQueryException, while `filterIndex @logStream = ...` returns that stream only.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-FilterIndex.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-fidx-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _rm_group(logs, group))
    now_ms = int(time.time() * 1000)
    per_stream = {"ingest-a": 3, "ingest-b": 2}
    for stream, n in per_stream.items():
        logs.create_log_stream(logGroupName=group, logStreamName=stream)
        logs.put_log_events(
            logGroupName=group, logStreamName=stream,
            logEvents=[{"timestamp": now_ms + i, "message": f"{stream} line {i}"} for i in range(n)],
        )
    start_s, end_s = now_ms // 1000 - 300, now_ms // 1000 + 300

    # The legal neighbour: @logStream carries a default field index, so filterIndex narrows to it.
    indexed = 'filterIndex @logStream = "ingest-a" | fields @message'
    want = sorted(f"ingest-a line {i}" for i in range(per_stream["ingest-a"]))
    deadline = time.monotonic() + 150
    while True:
        qid = logs.start_query(logGroupNames=[group], startTime=start_s, endTime=end_s,
                               queryString=indexed)["queryId"]
        res = _result(ctx, logs, qid)
        assert res["status"] == "Complete", f"filterIndex on @logStream ended {res['status']!r}"
        got = sorted(c["value"] for row in res["results"] for c in row if c["field"] == "@message")
        if got == want:
            break
        assert time.monotonic() < deadline, f"filterIndex @logStream returned {got!r}, want {want!r}"
        time.sleep(2)

    broken = 'filterIndex strlen(@logStream) = 8 | fields @message'
    refusal = _refused_with(lambda: logs.start_query(
        logGroupNames=[group], startTime=start_s, endTime=end_s, queryString=broken))
    assert refusal[0] == "MalformedQueryException", (
        f"filterIndex over a function call refused with {refusal[0]!r}, not MalformedQueryException"
    )
    msg = refusal[1]
    assert msg.startswith(_HEAD) and msg.endswith(_TAIL), (
        f"filterIndex over a function call gave message {msg!r}"
    )
    assert _UUID.fullmatch(msg[len(_HEAD):-len(_TAIL)]), (
        f"filterIndex over a function call gave message {msg!r}"
    )

    # The `in` form of the same indexed field is the other legal comparison and spans both streams.
    both = 'filterIndex @logStream in ["ingest-a", "ingest-b"] | fields @message'
    qid = logs.start_query(logGroupNames=[group], startTime=start_s, endTime=end_s,
                           queryString=both)["queryId"]
    res = _result(ctx, logs, qid)
    assert res["status"] == "Complete", f"filterIndex ... in [...] ended {res['status']!r}"
    got = sorted(c["value"] for row in res["results"] for c in row if c["field"] == "@message")
    want = sorted(f"{s} line {i}" for s, n in per_stream.items() for i in range(n))
    assert got == want, f"filterIndex @logStream in [both] returned {got!r}, want {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
