"""insights-unnest-into-a-numeric-literal-target-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-unnest-into-a-numeric-literal-target-rejected"
GROUP = "insights-query"
SERVICES = ["logs"]

_OVER = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
_BASKETS = [["pear", "fig"], ["plum"], ["kiwi", "lime", "date"]]
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _complete(logs, bounds: dict, text: str, budget_s: float = 90.0) -> list[dict]:
    """Rows of ``text`` once it completes, minus the @ptr column."""
    qid = logs.start_query(queryString=text, **bounds)["queryId"]
    assert isinstance(qid, str) and qid, f"StartQuery gave query id {qid!r}"
    cutoff = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _OVER:
            break
        assert time.monotonic() < cutoff, f"{text!r} stuck at {res['status']!r}"
        time.sleep(1.0)
    assert res["status"] == "Complete", f"{text!r} ended {res['status']!r}"
    return [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in res["results"]]


def _refusal(logs, bounds: dict, text: str) -> tuple[str, str]:
    """Code and message StartQuery refuses ``text`` with; an accepted query is stopped and fails."""
    try:
        started = logs.start_query(queryString=text, **bounds)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    logs.stop_query(queryId=started["queryId"])
    raise AssertionError(f"StartQuery accepted {text!r}: {started!r}")


def _texts_run_on(logs, group: str) -> list[str]:
    """Every query string DescribeQueries reports for ``group``, all pages."""
    found, token = [], None
    while True:
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        found.extend(q.get("queryString", "") for q in page.get("queries", []))
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """`unnest <list> into` needs a field name: a numeric literal target is refused with
    MalformedQueryException at the literal and never runs, while a named target flattens each list.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Unnest.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-unnestlit-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="baskets")

    t0 = int(time.time() * 1000) - 60_000
    logs.put_log_events(logGroupName=group, logStreamName="baskets", logEvents=[
        {"timestamp": t0 + i * 300, "message": json.dumps({"fruit": items})}
        for i, items in enumerate(_BASKETS)
    ])
    start_s, end_s = t0 // 1000 - 30, t0 // 1000 + 300
    bounds = {"logGroupNames": [group], "startTime": start_s, "endTime": end_s}

    # Wait for ingestion: the event count settles once every basket is searchable.
    settled = [{"n": str(len(_BASKETS))}]
    delay = 2.0
    for _ in range(20):
        seen = _complete(logs, bounds, "stats count(*) as n")
        left = ctx.time_left()
        left = 300.0 if left is None else left
        if seen == settled or left < 120:
            break
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    assert seen == settled, f"query engine counted {seen!r}, expected {settled!r}"

    named = "fields jsonParse(@message) as doc | unnest doc.fruit into item | display item"
    rows = _complete(logs, bounds, named)
    flat = sorted(f for basket in _BASKETS for f in basket)
    assert sorted(r.get("item", "") for r in rows) == flat, (
        f"{named!r} returned {rows!r}, expected one row per element of {flat!r}")

    literal = "fields jsonParse(@message) as doc | unnest doc.fruit into 7"
    code, message = _refusal(logs, bounds, literal)
    # The position counts from the source clause the service puts ahead of the query text.
    source = f'SOURCE "{group}" START={start_s * 1000} END={end_s * 1000 + 999} | '
    detail = (f"unexpected symbol found 7 at line 1 and position "
              f"{len(source) + literal.rindex('7')}")
    head = (f"{detail} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            "Request ID: ")
    tail = "; Proxy: null)"
    request_id = message[len(head):-len(tail)]
    assert (code == "MalformedQueryException" and message.startswith(head)
            and message.endswith(tail) and re.fullmatch(_UUID, request_id)), (
        f"unnest into a literal answered {code!r} {message!r}; expected MalformedQueryException "
        f"{head!r}<request id>{tail!r}")

    listed = _texts_run_on(logs, group)
    assert any(q.endswith("| " + named) for q in listed), f"accepted query not listed: {listed!r}"
    assert not any(q.endswith("| " + literal) for q in listed), (
        f"refused query was listed as run: {listed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
