"""insights-filter-without-a-condition-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-filter-without-a-condition-rejected"
GROUP = "insights-grammar"
SERVICES = ["logs"]

_ENDED = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
_MALFORMED = "MalformedQueryException"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal_of(send) -> tuple[str, str]:
    """The (code, message) a refused StartQuery carries; an accepted query raises instead."""
    try:
        accepted = send()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartQuery started a query it must refuse: {accepted!r}")


def _results(logs, ctx, qid: str) -> list[dict]:
    """The completed rows of query ``qid``."""
    until = time.monotonic() + max(10.0, min(120.0, (ctx.time_left() or 300.0) - 60.0))
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _ENDED:
            break
        assert time.monotonic() < until, f"query {qid!r} was still {res['status']!r}"
        time.sleep(1)
    assert res["status"] == "Complete", f"query finished {res['status']!r}"
    return [{c["field"]: c["value"] for c in row} for row in res["results"]]


def _query_texts(logs, group: str) -> dict[str, str]:
    """queryId -> compiled queryString for every query listed on ``group``."""
    texts, token = {}, None
    while True:
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        texts.update({q["queryId"]: q["queryString"] for q in page.get("queries", [])})
        token = page.get("nextToken")
        if not token:
            return texts


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """filter needs a condition: with none, at the end of the query or straight before the next
    pipe, StartQuery refuses it as a parse error and starts nothing; with one it selects events.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Filter.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-filter-bare-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="orders")
    orders = [("o1", 200), ("o2", 503), ("o3", 200), ("o4", 404), ("o5", 503)]
    begin = (int(time.time()) - 600) * 1000
    logs.put_log_events(logGroupName=group, logStreamName="orders", logEvents=[
        {"timestamp": begin + i * 1000, "message": json.dumps({"order": o, "code": c})}
        for i, (o, c) in enumerate(orders)
    ])
    lo, hi = begin // 1000 - 60, int(time.time()) + 60

    def send(text: str):
        return lambda: logs.start_query(logGroupName=group, startTime=lo, endTime=hi,
                                        queryString=text)

    legal = "fields order | filter code >= 500 | sort order asc"
    want = [o for o, c in orders if c >= 500]
    until = time.monotonic() + max(10.0, min(180.0, (ctx.time_left() or 300.0) - 90.0))
    while True:
        control_id = send(legal)()["queryId"]
        assert isinstance(control_id, str) and re.fullmatch(r"[!-~]{1,256}", control_id), (
            f"control query id of type {type(control_id).__name__}, length {len(str(control_id))}"
        )
        picked = [r.get("order") for r in _results(logs, ctx, control_id)]
        if picked == want:
            break
        assert time.monotonic() < until, f"filter code >= 500 selected {picked!r}, want {want!r}"
        time.sleep(2)

    # A refusal's position counts from the start of the compiled query that wraps the text sent.
    listing_by = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 300.0) - 60.0))
    compiled = _query_texts(logs, group).get(control_id)
    while compiled is None and time.monotonic() < listing_by:  # the listing may lag the run
        time.sleep(1)
        compiled = _query_texts(logs, group).get(control_id)
    assert compiled is not None and legal in compiled, (
        f"DescribeQueries did not list the control query with its text: {compiled!r}"
    )
    offset = compiled.index(legal)

    at_end = "fields order | filter"
    before_pipe = "fields order | filter | sort order asc"
    cases = [
        (at_end, "<EOF>", offset + len(at_end)),
        # Followed by a pipe, the refusal lands on the field after the next command's keyword.
        (before_pipe, "order", offset + before_pipe.rindex("order")),
    ]
    for text, symbol, position in cases:
        code, message = _refusal_of(send(text))
        head = f"unexpected symbol found {symbol} at line 1 and position {position}"
        tail = f" (Service: AWSLogs; Status Code: 400; Error Code: {_MALFORMED}; Request ID: "
        assert code == _MALFORMED and message.startswith(head + tail) and message.endswith(
            "; Proxy: null)"
        ), f"{text!r} was refused with {(code, message)!r}; expected {_MALFORMED} with {head!r}"

    listed = [q for q in _query_texts(logs, group).values()
              if q.endswith((at_end, before_pipe))]
    assert listed == [], f"refused filter queries were listed as started: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
