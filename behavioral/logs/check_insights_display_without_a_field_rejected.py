"""insights-display-without-a-field-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-display-without-a-field-rejected"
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


_EOF_REFUSAL = re.compile(
    r"unexpected symbol found <EOF> at line 1 and position (\d+)"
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
    """A display command naming no field is refused with MalformedQueryException and starts no
    query, while display with one field projects only that field over the same events.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Display.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqdisp-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="orders")
    first_ms = int(time.time() * 1000) - 60_000
    logs.put_log_events(
        logGroupName=group,
        logStreamName="orders",
        logEvents=[
            {"timestamp": first_ms + i * 1000, "message": json.dumps({"order": i, "region": "west"})}
            for i in (1, 2, 3)
        ],
    )
    now_s = int(time.time())
    window = (now_s - 600, now_s + 120)

    # The reported position counts from the service's rewritten query, so two queries that differ
    # only in length before the bare display must report end-of-input positions that far apart.
    found = {}
    for bad in ("fields order | display", "fields order, region | display"):
        code, message = _refused(
            lambda q=bad: logs.start_query(
                logGroupName=group, startTime=window[0], endTime=window[1], queryString=q
            )
        )
        assert code == "MalformedQueryException", f"{bad!r} was refused with {code!r}"
        assert message.startswith("unexpected symbol found <EOF> at line 1 and position ") and message.endswith(
            "; Proxy: null)"
        ), f"{bad!r} refusal said {message!r}"
        at = _EOF_REFUSAL.fullmatch(message)
        assert at, f"{bad!r} refusal said {message!r}, expected an end-of-input MalformedQueryException"
        found[bad] = int(at.group(1))
    short, longer = found.values()
    assert longer - short == len(", region"), f"end-of-input positions were {found!r}"
    listed = logs.describe_queries(logGroupName=group)["queries"]
    assert listed == [], f"a refused query must start nothing, the group lists {listed!r}"

    good = "fields order, region | sort order asc | display order"
    rows = []
    for _attempt in range(10):
        answer = _finished(logs, group, good, window)
        assert answer["status"] == "Complete", f"{good!r} ended {answer['status']!r}"
        rows = [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in answer["results"]]
        if len(rows) == 3:
            break
        time.sleep(2 + _attempt)
    assert rows == [{"order": "1"}, {"order": "2"}, {"order": "3"}], (
        f"display order must emit only order for each event, got {rows!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
