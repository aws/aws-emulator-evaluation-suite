"""insights-stddev-without-a-field-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-stddev-without-a-field-rejected"
GROUP = "insights-query"
SERVICES = ["logs"]

_DONE = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _wrapped(detail: str, said: str) -> str:
    """``detail`` inside the suffix CloudWatch Logs adds; its request id is read back from ``said``."""
    tag = "; Request ID: "
    cut = said.rfind(tag)
    rid = said[cut + len(tag):cut + len(tag) + 36] if cut >= 0 else "<none>"
    return (f"{detail} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            f"Request ID: {rid}; Proxy: null)")


def _refusal(logs, request: dict) -> tuple[str, str]:
    """Code and message StartQuery refused ``request`` with; a started query is stopped and fails."""
    try:
        began = logs.start_query(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    try:  # a short query may already have ended on its own
        logs.stop_query(queryId=began["queryId"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidParameterException":
            raise
    raise AssertionError(f"StartQuery started {request['queryString']!r}: {began!r}")


def _answer(logs, request: dict, *, wait_s: float = 90.0) -> list[dict]:
    """Rows of one query run to its end, which must be Complete, as field-to-value maps."""
    qid = logs.start_query(**request)["queryId"]
    stop_at = time.monotonic() + wait_s
    while True:
        out = logs.get_query_results(queryId=qid)
        if out["status"] in _DONE:
            assert out["status"] == "Complete", f"{request['queryString']!r} ended {out!r}"
            return [{c["field"]: c["value"] for c in row} for row in out["results"]]
        assert time.monotonic() < stop_at, f"{request['queryString']!r} still {out['status']!r}"
        time.sleep(1.0)


def _history(logs, group: str) -> list[str]:
    """Every query string DescribeQueries keeps for ``group``, page after page."""
    texts, extra = [], {}
    while True:
        page = logs.describe_queries(logGroupName=group, **extra)
        texts += [q.get("queryString", "") for q in page.get("queries", [])]
        if not page.get("nextToken"):
            return texts
        extra = {"nextToken": page["nextToken"]}


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """stddev() needs the field it measures: stats stddev() with no argument is refused at
    StartQuery and never registered, while stddev(size) over the same events answers their spread.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-sdnoarg-")
    stream = "sizes"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _drop(name=group):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop)
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    # Values 2, 4, 4, 4, 5, 5, 7, 9 have a mean of 5 and a population deviation of exactly 2.
    sizes = [2, 4, 4, 4, 5, 5, 7, 9]
    origin_ms = int(time.time() * 1000) - 60_000
    logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[
        {"timestamp": origin_ms + i * 700, "message": json.dumps({"size": s})}
        for i, s in enumerate(sizes)
    ])
    lo_s, hi_s = origin_ms // 1000 - 20, origin_ms // 1000 + 200
    span = {"logGroupNames": [group], "startTime": lo_s, "endTime": hi_s}

    # Written events reach the query engine after an ingestion delay; wait for all of them.
    target = [{"seen": str(len(sizes))}]
    pause, until = 1.0, time.monotonic() + 150
    while True:
        tally = _answer(logs, {**span, "queryString": "stats count(*) as seen"})
        if tally == target or time.monotonic() > until:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    assert tally == target, f"the events never all became queryable: {tally!r}"

    good = "stats stddev(size) as spread"
    rows = _answer(logs, {**span, "queryString": good})
    assert len(rows) == 1 and float(rows[0].get("spread", "nan")) == 2.0, (
        f"{good!r} gave {rows!r}, expected one row with spread 2")

    bad = "stats stddev() as spread"
    code, message = _refusal(logs, {**span, "queryString": bad})
    detail = "Query cannot be compiled"
    assert (code, message) == ("MalformedQueryException", _wrapped(detail, message)), (
        f"{bad!r} answered {code!r} {message!r}")

    # Only the accepted query reached the group's query history.
    lead = f'SOURCE "{group}" START={lo_s * 1000} END={hi_s * 1000 + 999} | '
    # A started query reaches DescribeQueries after a short delay; poll until it is listed.
    listed_by = time.monotonic() + 60
    while True:
        texts = _history(logs, group)
        if lead + good in texts or time.monotonic() > listed_by:
            break
        time.sleep(2.0)
    assert lead + good in texts, f"accepted query absent from DescribeQueries: {texts!r}"
    assert not any(bad in t for t in texts), f"refused query listed by DescribeQueries: {texts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
