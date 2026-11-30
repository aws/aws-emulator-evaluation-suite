"""insights-anomaly-without-preceding-pattern-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-anomaly-without-preceding-pattern-rejected"
GROUP = "insights-grammar"
SERVICES = ["logs"]

_LINES = [
    "worker 3 finished job 118 in 42 ms",
    "worker 1 finished job 119 in 40 ms",
    "worker 3 finished job 120 in 47 ms",
    "worker 2 finished job 121 in 39 ms",
    "cache refreshed for region west",
    "cache refreshed for region east",
]

_NO_PATTERN = "fields @timestamp, @message | anomaly"
_WITH_ARG_SHORT = "pattern @message | anomaly @message"
_WITH_ARG_LONG = "fields @timestamp, @message | pattern @message | anomaly @message"
_LEGAL = "fields @timestamp, @message | pattern @message | anomaly"

_ENVELOPE = re.compile(r" \(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
                       r"Request ID: ([0-9a-f-]{36}); Proxy: null\)$")
# Positions count in the query as the service rewrites it: 50 characters plus the group name
# precede the submitted text.
_REWRITE_PREFIX = 50


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises on anything but the resource's not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` was refused with; an accepted call raises, quoting what came back."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected StartQuery to be refused, it returned {out!r}")


def _enveloped(detail: str, message: str) -> str:
    """``detail`` in the service's error envelope, carrying the request id the message names."""
    found = _ENVELOPE.search(message)
    rid = found.group(1) if found else "<no request id>"
    return (f"{detail} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            f"Request ID: {rid}; Proxy: null)")


def _completed(logs, group: str, start_s: int, end_s: int, text: str) -> dict:
    """The GetQueryResults answer of a Logs Insights query once it is Complete."""
    qid = logs.start_query(
        logGroupNames=[group], startTime=start_s, endTime=end_s, queryString=text
    )["queryId"]
    deadline = time.monotonic() + 120
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] == "Complete":
            return got
        assert got["status"] in ("Scheduled", "Running"), (
            f"query {text!r} ended {got['status']!r}, not Complete"
        )
        assert time.monotonic() < deadline, f"query {text!r} still {got['status']!r} after 120 s"
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """`anomaly` not preceded by `pattern` is refused with MalformedQueryException, as is `anomaly` given
    an argument; `pattern @message | anomaly` over the same events completes and scans all of them.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Anomaly.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-anomaly-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="workers")
    listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
    mine = [g["creationTime"] for g in listed if g["logGroupName"] == group]
    assert len(mine) == 1, f"DescribeLogGroups listed {len(mine)} groups named {group!r}"
    created_ms = mine[0]

    # anomaly compares against a baseline that ends where the query starts, which must not
    # precede the group's creation, so the window and the events start after it.
    first_ms = created_ms + 2_000
    # Events must not be stamped in the future, so the clock passes the first stamp before the write.
    while time.time() * 1000 <= first_ms + len(_LINES) * 100:
        time.sleep(0.2)  # fixed-wait: under 3 s, until the planted stamps are in the past
    logs.put_log_events(
        logGroupName=group,
        logStreamName="workers",
        logEvents=[{"timestamp": first_ms + i * 100, "message": m} for i, m in enumerate(_LINES)],
    )
    start_s, end_s = created_ms // 1000 + 1, int(time.time()) + 600

    seen = None
    for _ in range(25):
        seen = _completed(logs, group, start_s, end_s, "stats count(*) as n")["results"]
        if [[f["value"] for f in row if f["field"] == "n"] for row in seen] == [[str(len(_LINES))]]:
            break
        time.sleep(2)
    else:
        raise AssertionError(f"Insights never counted {len(_LINES)} events; last answer {seen!r}")

    # Positive control: the legal neighbour completes over every planted event.
    legal = _completed(logs, group, start_s, end_s, _LEGAL)
    matched = legal["statistics"]["recordsMatched"]
    assert matched == float(len(_LINES)), (
        f"pattern | anomaly matched {matched!r} records, expected all {len(_LINES)} planted events"
    )

    code, msg = _refusal(
        lambda: logs.start_query(
            logGroupNames=[group], startTime=start_s, endTime=end_s, queryString=_NO_PATTERN
        )
    )
    expected = _enveloped(
        "Compile Error - Anomaly compilation Failed : Anomaly operation has to be used after Pattern", msg
    )
    assert (code, msg) == ("MalformedQueryException", expected), (
        f"anomaly without pattern refused with {code!r} {msg!r}, expected MalformedQueryException {expected!r}"
    )

    # Each refusal points at the argument after anomaly, at its index in the rewritten query.
    for text in (_WITH_ARG_SHORT, _WITH_ARG_LONG):
        code, msg = _refusal(
            lambda t=text: logs.start_query(
                logGroupNames=[group], startTime=start_s, endTime=end_s, queryString=t
            )
        )
        pos = _REWRITE_PREFIX + len(group) + text.rindex("@")
        expected = _enveloped(f"unexpected symbol found @ at line 1 and position {pos}", msg)
        assert (code, msg) == ("MalformedQueryException", expected), (
            f"query {text!r} refused with {code!r} {msg!r}, expected MalformedQueryException {expected!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
