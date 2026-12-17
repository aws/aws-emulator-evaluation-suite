"""insights-pct-negative-percent-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-pct-negative-percent-rejected"
GROUP = "insights-query"
SERVICES = ["logs"]

_DONE = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is already gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _finished_rows(logs, request: dict, *, budget_s: float = 90.0) -> list[dict]:
    """Rows of a query that ran to Complete, each as a field-to-value dict."""
    qid = logs.start_query(**request)["queryId"]
    until = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _DONE:
            assert res["status"] == "Complete", f"{request['queryString']!r} ended as {res!r}"
            return [{c["field"]: c["value"] for c in row} for row in res["results"]]
        assert time.monotonic() < until, f"{request['queryString']!r} stuck {res['status']!r}"
        time.sleep(1.5)


def _rejection(logs, request: dict):
    """``(code, message, request_id)`` of a refused StartQuery; an accepted query fails the check."""
    try:
        started = logs.start_query(**request)
    except ClientError as exc:
        said = exc.response["Error"].get("Message", "")
        # The id quoted in the message is the service's internal one, not the HTTP request id.
        quoted = re.findall(r"Request ID: ([^;)]+)", said)
        assert quoted and _UUID.fullmatch(quoted[-1]), f"no uuid request id quoted in {said!r}"
        return exc.response["Error"]["Code"], said, quoted[-1]
    logs.stop_query(queryId=started["queryId"])
    raise AssertionError(f"StartQuery accepted {request['queryString']!r}: {started!r}")


def _listed_queries(logs, group: str) -> list[str]:
    """Every query string DescribeQueries reports for ``group``, all pages read."""
    found, args = [], {"logGroupName": group}
    while True:
        page = logs.describe_queries(**args)
        found.extend(item.get("queryString", "") for item in page.get("queries", []))
        if not page.get("nextToken"):
            return found
        args["nextToken"] = page["nextToken"]


def _history_holding(logs, group: str, wanted: str) -> list[str]:
    """Poll DescribeQueries for ``group`` until ``wanted`` is listed; raise if it never is."""
    pause = 1.0
    for _ in range(10):
        history = _listed_queries(logs, group)
        if wanted in history:
            return history
        time.sleep(pause)
        pause = min(pause * 1.5, 4.0)
    raise AssertionError(f"DescribeQueries never listed {wanted!r}; last read {history!r}")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """pct() takes a percent of at least 0: pct(f, -1) is refused at StartQuery naming the negated
    literal and its span, while pct(f, 0) at the lower edge answers the field's minimum.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-pctneg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda name=group: logs.delete_log_group(logGroupName=name),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="timings")

    waits = [33, 12, 71, 5, 48, 26]
    head_ms = int(time.time() * 1000) - 100_000
    logs.put_log_events(logGroupName=group, logStreamName="timings", logEvents=[
        {"timestamp": head_ms + i * 800, "message": json.dumps({"wait": w})}
        for i, w in enumerate(waits)])
    lo_s, hi_s = head_ms // 1000 - 40, head_ms // 1000 + 260
    span = {"logGroupNames": [group], "startTime": lo_s, "endTime": hi_s}

    # The events become queryable after a short ingestion delay.
    ready = [{"seen": str(len(waits))}]
    gap = 1.0
    for _ in range(12):
        seen = _finished_rows(logs, {**span, "queryString": "stats count(*) as seen"})
        if seen == ready:
            break
        time.sleep(gap)
        gap = min(gap * 1.5, 2.0)
    assert seen == ready, f"the group never counted {ready!r}; last count {seen!r}"

    edge = "stats pct(wait, 0) as floor_wait"
    floor = _finished_rows(logs, {**span, "queryString": edge})
    assert floor == [{"floor_wait": str(min(waits))}], (
        f"{edge!r} returned {floor!r}, expected the minimum {min(waits)!r}")

    below = "stats pct(wait, -1) as floor_wait"
    code, message, request_id = _rejection(logs, {**span, "queryString": below})
    # The service reports offsets within the query it rewrites behind a source clause.
    rewritten = f'SOURCE "{group}" START={lo_s * 1000} END={hi_s * 1000 + 999} | '
    at = len(rewritten) + below.index("-1")
    detail = f"Expression is invalid: (- 1L) ([{at},{at + 1}])"
    expected = (f"{detail} (Service: AWSLogs; Status Code: 400; Error Code: "
                f"MalformedQueryException; Request ID: {request_id}; Proxy: null)")
    assert (code, message) == ("MalformedQueryException", expected), (
        f"{below!r} was refused as {code!r} {message!r}; expected {expected!r}")

    history = _history_holding(logs, group, rewritten + edge)
    assert rewritten + below not in history, f"the refused query was listed: {history!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
