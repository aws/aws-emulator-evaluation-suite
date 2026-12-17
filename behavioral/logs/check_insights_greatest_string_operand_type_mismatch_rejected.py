"""insights-greatest-string-operand-type-mismatch-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-greatest-string-operand-type-mismatch-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_DONE = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
_MISMATCH = re.compile(
    r"Type Mismatch \(\[(\d+),\d+\]\) \(Service: AWSLogs; Status Code: 400; "
    r"Error Code: MalformedQueryException; Request ID: "
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}); Proxy: null\)")


def _gone_ok(undo, *missing):
    """Cleanup that calls ``undo`` and swallows only the codes in ``missing``."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _budget(ctx, cap_s: float) -> float:
    """A wait bound inside what the runner leaves this check."""
    left = ctx.time_left()
    return cap_s if left is None else max(20.0, min(cap_s, left - 45.0))


def _refusal(logs, **request):
    """(code, message) of a refused StartQuery; an accepted query is stopped and fails the check."""
    try:
        qid = logs.start_query(**request)["queryId"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    logs.stop_query(queryId=qid)
    raise AssertionError(f"StartQuery accepted {request['queryString']!r}; AWS refuses it")


def _full_text(head, rid):
    """``head`` plus the service's error trailer naming request ``rid``."""
    return (f"{head} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            f"Request ID: {rid}; Proxy: null)")


def _finished_rows(logs, group, window, text, deadline):
    """Rows of one query run to completion, as {field: value} without @ptr."""
    qid = logs.start_query(logGroupName=group, startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _DONE:
            assert res["status"] == "Complete", f"{text!r} ended as {res['status']!r}"
            return [{f["field"]: f["value"] for f in row if f["field"] != "@ptr"}
                    for row in res["results"]]
        assert time.monotonic() < deadline, f"{text!r} still {res['status']!r} at the deadline"
        time.sleep(1.0)


def _query_texts(logs, group):
    """Every query string DescribeQueries lists for ``group``."""
    texts, token = [], None
    while True:
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        texts += [q.get("queryString", "") for q in page.get("queries", [])]
        token = page.get("nextToken")
        if not token:
            return texts


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """greatest() takes numbers only: a string literal operand is refused as MalformedQueryException
    "Type Mismatch" spanning the command and starts no query, while a numeric literal operand runs.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-greatest-type-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda g=group: logs.delete_log_group(logGroupName=g),
                            "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="numbers")
    at_ms = int(time.time() * 1000)
    put = logs.put_log_events(logGroupName=group, logStreamName="numbers", logEvents=[
        {"timestamp": at_ms, "message": json.dumps({"low": 4, "high": 9})}])
    assert not put.get("rejectedLogEventsInfo"), f"the event was rejected: {put!r}"
    window = (at_ms // 1000 - 600, at_ms // 1000 + 60)

    refused = "fields greatest(low, 'a') as top"
    code, message = _refusal(logs, logGroupName=group, startTime=window[0], endTime=window[1],
                             queryString=refused)
    # The span opens wherever the service starts counting; it closes on the command's last
    # character, so its width is the query text's own length.
    shape = _MISMATCH.fullmatch(message or "")
    assert shape, f"{refused!r}: the message is not a Type Mismatch span: {(code, message)!r}"
    start, rid = int(shape.group(1)), shape.group(2)
    want = _full_text(f"Type Mismatch ([{start},{start + len(refused) - 1}])", rid)
    assert (code, message) == ("MalformedQueryException", want), (
        f"{refused!r}: expected {('MalformedQueryException', want)!r}, got {(code, message)!r}")

    # The legal neighbour: the same call with a numeric literal in place of the string.
    control = "fields greatest(low, 7) as lifted, greatest(high, 7) as kept"
    deadline = time.monotonic() + _budget(ctx, 180.0)
    rows = []
    while not rows:
        rows = _finished_rows(logs, group, window, control, deadline)
        if not rows:
            assert time.monotonic() < deadline, f"{control!r} never saw the event"
            time.sleep(2.0)  # a new event reaches Insights asynchronously
    got = [{k: float(v) for k, v in r.items()} for r in rows]
    assert got == [{"lifted": 7.0, "kept": 9.0}], (
        f"{control!r} on low=4, high=9: expected lifted=7, kept=9, got {rows!r}")
    listed = _query_texts(logs, group)
    while not any(control in t for t in listed):
        assert time.monotonic() < deadline, (
            "the accepted control query never appeared in DescribeQueries for the group")
        time.sleep(2.0)
        listed = _query_texts(logs, group)
    assert not [t for t in listed if refused in t], (
        f"the refused query was registered on the group beside the control: {listed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
