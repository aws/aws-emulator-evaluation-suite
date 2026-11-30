"""insights-limit-above-maximum-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-limit-above-maximum-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_TERMINAL = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _refused(call):
    """(code, message) of the error ``call`` raises; a success raises, quoting the response."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


_LIMIT_REFUSAL = re.compile(
    r"Row limit exceeded\. Specified: 100001\. Maximum: 100000 \(\[(\d+),(\d+)\]\)"
    r" \(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException;"
    r" Request ID: [0-9a-f-]{36}; Proxy: null\)"
)


def _finished(logs, group, query, window):
    """Start ``query`` over ``group`` and return the GetQueryResults answer once it is terminal."""
    qid = logs.start_query(
        logGroupName=group, startTime=window[0], endTime=window[1], queryString=query
    )["queryId"]
    assert _QUERY_ID.fullmatch(qid or ""), f"StartQuery returned queryId {qid!r}, not a UUID"
    deadline = time.monotonic() + 90
    while True:
        answer = logs.get_query_results(queryId=qid)
        if answer["status"] in _TERMINAL:
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{query!r} still {answer['status']!r} after 90 s")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A limit command one past its documented maximum of 100,000 is refused and starts no query,
    while limit 100000, its legal neighbour, completes and returns every matching event.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Limit.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqlim-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="lines")
    first_ms = int(time.time() * 1000) - 60_000
    lines = [f"line-{n} accepted" for n in range(1, 5)]
    logs.put_log_events(
        logGroupName=group,
        logStreamName="lines",
        logEvents=[{"timestamp": first_ms + i * 1000, "message": m} for i, m in enumerate(lines)],
    )
    now_s = int(time.time())
    window = (now_s - 600, now_s + 120)

    bad = "fields @message | sort @timestamp asc | limit 100001"
    code, message = _refused(
        lambda: logs.start_query(
            logGroupName=group, startTime=window[0], endTime=window[1], queryString=bad
        )
    )
    assert code == "MalformedQueryException", f"{bad!r} was refused with {code!r}"
    # The bracketed span counts from the service's rewritten query; it must cover "limit 100001".
    assert message.startswith("Row limit exceeded. Specified: 100001. Maximum: 100000 ([") and message.endswith(
        "; Proxy: null)"
    ), f"{bad!r} refusal said {message!r}"
    span = _LIMIT_REFUSAL.fullmatch(message)
    assert span, f"{bad!r} refusal said {message!r}, expected the row-limit MalformedQueryException"
    first, last = int(span.group(1)), int(span.group(2))
    assert last - first == len("limit 100001") - 1, f"the refusal's span [{first},{last}] is not the limit clause"
    listed = logs.describe_queries(logGroupName=group)["queries"]
    assert listed == [], f"a refused query must start nothing, the group lists {listed!r}"

    good = "fields @message | sort @timestamp asc | limit 100000"
    got = []
    for _attempt in range(10):
        answer = _finished(logs, group, good, window)
        assert answer["status"] == "Complete", f"{good!r} ended {answer['status']!r}"
        got = [c["value"] for row in answer["results"] for c in row if c["field"] == "@message"]
        if len(got) == len(lines):
            break
        time.sleep(2 + _attempt)
    assert got == lines, f"{good!r} returned {got!r}, expected every event in time order {lines!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
