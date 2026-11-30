"""insights-datefloor-without-a-period-rejected."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-datefloor-without-a-period-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_NO_PERIOD = "fields datefloor(@timestamp) as floored"
_NOT_A_PERIOD = "fields datefloor(@timestamp, 1x) as floored"
_LEGAL = "fields @message, datefloor(@timestamp, 1m) as floored"

# The refusal names the offending command as [first,last] character offsets in the expanded query,
# which puts a source clause of 50 characters plus the log group name ahead of the query text.
_SOURCE_CLAUSE = 50
_SHAPE = re.compile(
    r"Too Few Arguments \(\[\d+,\d+\]\) \(Service: AWSLogs; Status Code: 400; "
    r"Error Code: MalformedQueryException; Request ID: ([0-9a-f-]{36}); Proxy: null\)"
)


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _drop_group(logs, name: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the query was accepted, but AWS refuses it; response {out!r}")


def _expected(message: str, group: str, query: str) -> str:
    """The exact refusal of single-command ``query`` on ``group``; only the request id is read back."""
    found = _SHAPE.fullmatch(message or "")
    rid = found.group(1) if found else "?"
    start = _SOURCE_CLAUSE + len(group)
    end = start + len(query) - 1
    return (
        f"Too Few Arguments ([{start},{end}]) (Service: AWSLogs; Status Code: 400; "
        f"Error Code: MalformedQueryException; Request ID: {rid}; Proxy: null)"
    )


def _listed_ids(logs, group: str) -> set[str]:
    """Every query id DescribeQueries lists for ``group``, across all pages."""
    ids: set[str] = set()
    kwargs = {"logGroupName": group}
    while True:
        page = logs.describe_queries(**kwargs)
        ids.update(q["queryId"] for q in page["queries"])
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


def _complete_rows(logs, group: str, query: str) -> tuple[str, list]:
    """Query id and result rows of ``query`` over the last half hour, once it completes."""
    t = int(time.time())
    qid = logs.start_query(
        logGroupName=group, startTime=t - 1800, endTime=t + 120, queryString=query
    )["queryId"]
    stop = time.monotonic() + 90.0
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{query!r} was still {res['status']!r} after 90s")
        time.sleep(1.0)
    assert res["status"] == "Complete", f"{query!r} ended {res['status']!r}, expected 'Complete'"
    return qid, res["results"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartQuery refuses datefloor() without a period, or with a token that is no period, as
    MalformedQueryException naming the offending command's span; datefloor(@timestamp, 1m) returns
    the minute floor, and DescribeQueries lists only the accepted queries.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqfloor-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName="tick")

    stamp = int(time.time() * 1000) - 5_000
    put = logs.put_log_events(
        logGroupName=group, logStreamName="tick",
        logEvents=[{"timestamp": stamp, "message": json.dumps({"tick": 1})}],
    )
    assert not put.get("rejectedLogEventsInfo"), f"event was rejected: {put['rejectedLogEventsInfo']!r}"

    floor_s = (stamp - stamp % 60_000) // 1000
    # Insights renders a timestamp value as UTC "yyyy-MM-dd HH:mm:ss.SSS".
    want = datetime.fromtimestamp(floor_s, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.000")
    accepted: set[str] = set()
    stop = time.monotonic() + max(90.0, min(200.0, _time_left(ctx) - 40.0))
    while True:
        qid, rows = _complete_rows(logs, group, _LEGAL)
        accepted.add(qid)
        values = [c.get("value") for r in rows for c in r if c["field"] == "floored"]
        if values or time.monotonic() > stop:
            break
        time.sleep(2.0)
    assert values == [want], f"{_LEGAL!r} returned {values!r}, expected the minute floor [{want!r}]"

    now = int(time.time())
    for query in (_NO_PERIOD, _NOT_A_PERIOD):
        code, message = _refusal(
            lambda q=query: logs.start_query(
                logGroupName=group, startTime=now - 1800, endTime=now + 120, queryString=q
            )
        )
        text = _expected(message, group, query)
        assert (code, message) == ("MalformedQueryException", text), (
            f"{query!r} was refused with {(code, message)!r}, expected MalformedQueryException {text!r}"
        )

    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 20.0))
    while True:
        listed = _listed_ids(logs, group)
        if accepted <= listed or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert accepted <= listed, (
        f"DescribeQueries listed {len(accepted & listed)} of the {len(accepted)} accepted queries"
    )
    assert listed <= accepted, (
        f"DescribeQueries listed {len(listed - accepted)} queries beyond the {len(accepted)} accepted; "
        "a refused query is never recorded"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
