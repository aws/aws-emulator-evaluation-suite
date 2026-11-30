"""insights-diff-without-a-preceding-pattern-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-diff-without-a-preceding-pattern-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_DONE = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
_REFUSED = "fields @message | diff"
_ACCEPTED = "pattern @message | diff"
_REASON = "Compile Error - Diff compilation Failed : Diff operation has to be used after Pattern"
# Query window length; the compared baseline is the equally long period just before it.
_SPAN_S = 10


def _gone_ok(undo, *absent_codes: str):
    """Wrap a delete so only the resource's own absent codes are tolerated; anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartQuery accepted a query AWS refuses and returned {got!r}")


def _with_suffix(text: str, code: str, message: str) -> str:
    """``text`` followed by the service's error suffix, reusing the request id ``message`` names."""
    rid = message.rsplit("Request ID: ", 1)[-1].split(";", 1)[0] if "Request ID: " in message else "?"
    return (
        f"{text} (Service: AWSLogs; Status Code: 400; Error Code: {code}; "
        f"Request ID: {rid}; Proxy: null)"
    )


def _finish(logs, query_id: str, *, budget_s: float = 90.0) -> dict:
    """GetQueryResults until the query leaves Scheduled/Running; raises if it never does."""
    stop = time.monotonic() + budget_s
    while True:
        out = logs.get_query_results(queryId=query_id)
        if out["status"] in _DONE:
            return out
        if time.monotonic() > stop:
            raise AssertionError(f"query stayed {out['status']!r} for {budget_s}s")
        time.sleep(1.0)


def _rows(logs, query: str, window: dict) -> list[dict]:
    """Run ``query`` until it completes with rows; ingested events become visible eventually."""
    stop = time.monotonic() + 150.0
    while True:
        qid = logs.start_query(queryString=query, **window)["queryId"]
        out = _finish(logs, qid)
        assert out["status"] == "Complete", f"{query!r} ended {out['status']!r}, expected 'Complete'"
        rows = [{f["field"]: f["value"] for f in r} for r in out["results"]]
        if rows:
            return rows
        if time.monotonic() > stop:
            raise AssertionError(f"{query!r} completed with no rows for 150s")
        time.sleep(2.0)


def _query_strings(logs, group: str, want: str) -> list[str]:
    """Every queryString DescribeQueries lists for ``group``, polled until one ends with ``want``.

    The listed form carries the query after a SOURCE/START/END prefix and a pipe."""
    stop = time.monotonic() + 60.0
    while True:
        seen, token = [], None
        while True:
            page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
            seen.extend(q.get("queryString") for q in page["queries"])
            token = page.get("nextToken")
            if not token:
                break
        if any(q.endswith(f"| {want}") for q in seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"DescribeQueries never listed {want!r}; saw {seen!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """`diff` compares log patterns, so StartQuery refuses it when no `pattern` command precedes
    it, while `pattern @message | diff` over the same window runs and returns pattern rows.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_AnalyzeLogData_Compare.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqdiff-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _gone_ok(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="app")
    found = [
        g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if g["logGroupName"] == group
    ]
    assert len(found) == 1, f"DescribeLogGroups listed {len(found)} groups named as created"
    created_s = found[0]["creationTime"] // 1000 + 1

    # The baseline period must not start before the group existed, so the window opens one span
    # after creation and the check waits for the window to close before querying it.
    # fixed-wait: diff refuses a window whose baseline precedes the group's creation time
    start_s = created_s + 2 * _SPAN_S
    end_s = start_s + _SPAN_S
    while time.time() < end_s + 1:
        time.sleep(1.0)
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="app",
        logEvents=[
            {"timestamp": (start_s + 2) * 1000 + i, "message": f"job {i} finished in 3ms"}
            for i in range(3)
        ],
    )
    assert not put.get("rejectedLogEventsInfo"), (
        f"PutLogEvents rejected events: {put['rejectedLogEventsInfo']!r}"
    )
    window = {"logGroupNames": [group], "startTime": start_s, "endTime": end_s}

    got = _refusal(lambda: logs.start_query(queryString=_REFUSED, **window))
    expected = ("MalformedQueryException", _with_suffix(_REASON, got[0], got[1]))
    assert got == expected, f"{_REFUSED!r} was refused with {got!r}; expected {expected!r}"

    rows = _rows(logs, _ACCEPTED, window)
    assert len(rows) == 1, f"{_ACCEPTED!r} returned {len(rows)} pattern rows, expected 1: {rows!r}"
    row = rows[0]
    verdict = (row.get("@findingType"), row.get("@diffCount"), row.get("@baselinePattern"))
    assert verdict == ("NEW", "3", ""), (
        f"the pattern absent from the empty baseline read {verdict!r}; expected ('NEW', '3', '')"
    )
    listed = _query_strings(logs, group, _ACCEPTED)
    strays = [q for q in listed if q.endswith(f"| {_REFUSED}")]
    assert strays == [], f"the refused query was listed as run: {strays!r}"

    pattern = json.loads(row["@timelinePattern"])
    assert pattern.get("sampleCount") == "3", (
        f"the current-period pattern counted {pattern.get('sampleCount')!r} events, expected '3'"
    )
    text = pattern.get("pattern") or ""
    assert text.startswith("job ") and " finished in " in text, (
        f"the current-period pattern {text!r} does not follow the planted 'job N finished in' shape"
    )
    leaked = [i for i in range(3) if text.startswith(f"job {i} ")]
    assert leaked == [], f"the pattern kept a per-event job number {leaked!r}: {text!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
