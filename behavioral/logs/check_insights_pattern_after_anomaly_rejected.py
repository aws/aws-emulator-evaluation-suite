"""insights-pattern-after-anomaly-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-pattern-after-anomaly-rejected"
GROUP = "insights-query"
SERVICES = ["logs"]

_ENDS = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
_LINES = [f"checkout order={n} took {40 + n}ms" for n in range(6)] + [
    f"cache miss key=item{n}" for n in range(4)]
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


def _results(logs, frame: dict, text: str, budget_s: float = 120.0) -> dict:
    """GetQueryResults of ``text`` once it has completed."""
    qid = logs.start_query(queryString=text, **frame)["queryId"]
    assert isinstance(qid, str) and qid, f"StartQuery gave query id {qid!r}"
    stop = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _ENDS:
            break
        assert time.monotonic() < stop, f"{text!r} still {res['status']!r}"
        time.sleep(1.0)
    assert res["status"] == "Complete", f"{text!r} ended {res['status']!r}: {res!r}"
    return res


def _refused(logs, frame: dict, text: str) -> tuple[str, str]:
    """StartQuery's refusal of ``text``; if it starts instead, stop it and fail."""
    try:
        started = logs.start_query(queryString=text, **frame)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    logs.stop_query(queryId=started["queryId"])
    raise AssertionError(f"StartQuery ran {text!r}: {started!r}")


def _history(logs, group: str) -> list[str]:
    """Query strings DescribeQueries lists for ``group``, following every page."""
    texts, token = [], None
    while True:
        extra = {"nextToken": token} if token else {}
        page = logs.describe_queries(logGroupName=group, **extra)
        texts += [q.get("queryString", "") for q in page.get("queries", [])]
        token = page.get("nextToken")
        if not token:
            return texts


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """`pattern` may appear once in an anomaly query: a second `pattern` after `anomaly` is refused
    with MalformedQueryException and never starts, while `pattern @message | anomaly` completes.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Anomaly.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-patanom-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="app")

    created = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
               if g["logGroupName"] == group]
    assert len(created) == 1, f"DescribeLogGroups listed {len(created)} groups named as created"
    born_ms = created[0]["creationTime"]
    # The anomaly baseline ends where the window opens, which may not precede the group itself,
    # so the window and every event start on the first whole second after creation.
    open_s = born_ms // 1000 + 1
    first_ms = max(open_s * 1000 + 100, int(time.time() * 1000))
    logs.put_log_events(logGroupName=group, logStreamName="app", logEvents=[
        {"timestamp": first_ms + i * 50, "message": line} for i, line in enumerate(_LINES)
    ])
    frame = {"logGroupNames": [group], "startTime": open_s, "endTime": open_s + 900}

    # Ingestion is asynchronous; poll the event count until all lines are searchable.
    full = [{"n": str(len(_LINES))}]
    pause = 2.0
    for _ in range(20):
        rows = _results(logs, frame, "stats count(*) as n")["results"]
        seen = [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in rows]
        left = ctx.time_left()
        left = 300.0 if left is None else left
        if seen == full or left < 120:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    assert seen == full, f"query engine counted {seen!r}, expected {full!r}"

    legal = "pattern @message | anomaly"
    answer = _results(logs, frame, legal)
    matched = answer.get("statistics", {}).get("recordsMatched")
    assert matched == float(len(_LINES)), (
        f"{legal!r} matched {matched!r} records, expected all {len(_LINES)} written lines")

    repeated = "pattern @message | anomaly | pattern @message"
    code, message = _refused(logs, frame, repeated)
    head = ("Compile Error - Pattern compilation Failed : pattern Operation cannot be repeated "
            "(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            "Request ID: ")
    tail = "; Proxy: null)"
    request_id = message[len(head):-len(tail)]
    assert (code == "MalformedQueryException" and message.startswith(head)
            and message.endswith(tail) and re.fullmatch(_UUID, request_id)), (
        f"pattern after anomaly answered {code!r} {message!r}; expected MalformedQueryException "
        f"{head!r}<request id>{tail!r}")

    ran = _history(logs, group)
    assert any(q.endswith("| " + legal) for q in ran), f"accepted query not listed: {ran!r}"
    assert not any(q.endswith("| " + repeated) for q in ran), f"refused query listed: {ran!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
