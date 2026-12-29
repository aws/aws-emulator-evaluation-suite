"""insights-diff-unknown-period-modifier-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-diff-unknown-period-modifier-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_UNKNOWN = "pattern @message | diff previousYear"
_DOCUMENTED = (
    "pattern @message | diff previousDay",
    "pattern @message | diff previousWeek",
    "pattern @message | diff previousMonth",
)
_BARE = "pattern @message | diff"
# A refusal of a different command whose end-of-input position is known, used to learn where
# the service starts counting positions.
_REFERENCE = "fields @message | display"
_EOF_TEXT = "unexpected symbol found <EOF> at line 1 and position {}"
_BASELINE_TEXT = (
    "Compile Error - Diff compilation Failed : Query's baseline end time is either before the "
    "log groups creation time or exceeds the log groups log retention settings"
)
_TAIL = re.compile(
    r"(?P<text>.*) \(Service: AWSLogs; Status Code: 400; Error Code: (?P<code>\w+); "
    r"Request ID: (?P<rid>[0-9A-Za-z-]+); Proxy: null\)"
)
_POSITION = re.compile(r"unexpected symbol found <EOF> at line 1 and position (\d+)")
_WINDOW_S = 30
_FINISHED = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _undo_unless_gone(undo, *gone_codes: str):
    """Cleanup that calls ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartQuery accepted a query AWS refuses: {accepted!r}")


def _framed(text: str, code: str, message: str) -> str:
    """``text`` inside the service's error frame, carrying the request id the message names."""
    seen = _TAIL.fullmatch(message)
    rid = seen.group("rid") if seen else "<none>"
    return (
        f"{text} (Service: AWSLogs; Status Code: 400; Error Code: {code}; "
        f"Request ID: {rid}; Proxy: null)"
    )


def _settled(logs, query_id: str, ctx) -> dict:
    """GetQueryResults until the query reaches a final status; raises if it never does."""
    left = ctx.time_left()
    limit = 90.0 if left is None else max(5.0, min(90.0, left - 60.0))
    stop = time.monotonic() + limit
    while True:
        answer = logs.get_query_results(queryId=query_id)
        if answer["status"] in _FINISHED:
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"query stayed {answer['status']!r} for {limit:.0f}s")
        time.sleep(1.0)


def _listed(logs, group: str) -> list[str]:
    """Every query string DescribeQueries lists for ``group``."""
    found, token = [], None
    while True:
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        found += [q.get("queryString", "") for q in page.get("queries", [])]
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """`diff` takes only previousDay, previousWeek or previousMonth after it, so `diff previousYear`
    is refused with MalformedQueryException at end of input, while each of the three documented
    modifiers parses and bare `diff` runs.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Diff.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqdmod-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _undo_unless_gone(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="jobs")
    mine = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"] if g["logGroupName"] == group]
    assert len(mine) == 1, f"DescribeLogGroups listed {len(mine)} groups named as created"
    # The compared baseline is the equally long period before the window, so the window opens
    # one full span after the group was created.
    start_s = mine[0]["creationTime"] // 1000 + _WINDOW_S + 1
    end_s = start_s + _WINDOW_S
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="jobs",
        logEvents=[{"timestamp": (start_s + 3) * 1000 + i, "message": f"batch {i} done after 4s"} for i in range(4)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"PutLogEvents rejected events: {put['rejectedLogEventsInfo']!r}"
    window = {"logGroupNames": [group], "startTime": start_s, "endTime": end_s}

    reference = _refusal(lambda: logs.start_query(queryString=_REFERENCE, **window))
    at = _POSITION.match(reference[1])
    end_of_input = int(at.group(1)) if at else -1
    want = ("MalformedQueryException", _framed(_EOF_TEXT.format(end_of_input), reference[0], reference[1]))
    assert reference == want, (
        f"{_REFERENCE!r} was refused with {reference!r}; expected an end-of-input refusal"
    )
    origin = end_of_input - len(_REFERENCE)

    got = _refusal(lambda: logs.start_query(queryString=_UNKNOWN, **window))
    want = ("MalformedQueryException", _framed(_EOF_TEXT.format(origin + len(_UNKNOWN)), got[0], got[1]))
    assert got == want, f"{_UNKNOWN!r} was refused with {got!r}; expected {want!r}"

    # Each documented modifier passes the parser and reaches the baseline rule: a group created
    # moments ago has no events a day, a week or a month back.
    for documented in _DOCUMENTED:
        got = _refusal(lambda q=documented: logs.start_query(queryString=q, **window))
        want = ("MalformedQueryException", _framed(_BASELINE_TEXT, got[0], got[1]))
        assert got == want, f"{documented!r} was refused with {got!r}; expected {want!r}"

    rows: list[dict] = []
    for _ in range(10):
        qid = logs.start_query(queryString=_BARE, **window)["queryId"]
        answer = _settled(logs, qid, ctx)
        assert answer["status"] == "Complete", f"{_BARE!r} ended {answer['status']!r}"
        rows = [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in answer["results"]]
        if rows and all(json.loads(r.get("@timelinePattern", "{}")).get("sampleCount") == "4" for r in rows):
            break
        time.sleep(2.0)
    assert len(rows) == 1, f"{_BARE!r} returned {len(rows)} pattern rows, expected 1: {rows!r}"
    finding = (rows[0].get("@findingType"), rows[0].get("@diffCount"))
    assert finding == ("NEW", "4"), f"the pattern with an empty baseline read {finding!r}; expected ('NEW', '4')"

    queries: list[str] = []
    for _ in range(10):
        queries = _listed(logs, group)
        ran = [q for q in queries if q.endswith(_BARE)]
        if ran:
            break
        time.sleep(2.0)
    assert ran, f"DescribeQueries does not list the query that ran; it listed {queries!r}"
    strays = [q for q in queries if q.endswith((_UNKNOWN, *_DOCUMENTED))]
    assert strays == [], f"refused queries were listed as started: {strays!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
