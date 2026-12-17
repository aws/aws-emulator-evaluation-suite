"""insights-frommillis-unclosed-parenthesis-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-frommillis-unclosed-parenthesis-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_DONE = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
_UNEXPECTED = re.compile(
    r"unexpected symbol found as at line 1 and position (\d+) \(Service: AWSLogs; "
    r"Status Code: 400; Error Code: MalformedQueryException; Request ID: "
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
    """fromMillis( left unclosed is refused as MalformedQueryException naming the first token past
    the argument at a position that moves with the query text, starting no query; the closed call
    renders epoch millis 1600000000456 as the UTC time 2020-09-13 12:26:40.456.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-frommillis-paren-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda g=group: logs.delete_log_group(logGroupName=g),
                            "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="epochs")
    at_ms = int(time.time() * 1000)
    put = logs.put_log_events(logGroupName=group, logStreamName="epochs", logEvents=[
        {"timestamp": at_ms, "message": json.dumps({"epoch": 1600000000456})}])
    assert not put.get("rejectedLogEventsInfo"), f"the event was rejected: {put!r}"
    window = (at_ms // 1000 - 600, at_ms // 1000 + 60)

    # The same unclosed call twice, the second behind a fixed seven-character prefix: wherever
    # the service starts counting, the reported position moves by exactly that prefix.
    refused = "fields fromMillis(epoch as stamp"
    shifted = "fields epoch, fromMillis(epoch as stamp"
    found = {}
    for text in (refused, shifted):
        code, message = _refusal(logs, logGroupName=group, startTime=window[0],
                                 endTime=window[1], queryString=text)
        shape = _UNEXPECTED.fullmatch(message or "")
        assert shape, f"{text!r}: the message names no position of 'as': {(code, message)!r}"
        found[text] = (code, message, int(shape.group(1)), shape.group(2))
    where = found[refused][2]
    assert where >= refused.index(" as ") + 1, (
        f"{refused!r}: position {where} lies before the alias keyword")
    for text, at in ((refused, where), (shifted, where + len("epoch, "))):
        code, message, _, rid = found[text]
        want = _full_text(f"unexpected symbol found as at line 1 and position {at}", rid)
        assert (code, message) == ("MalformedQueryException", want), (
            f"{text!r}: expected {('MalformedQueryException', want)!r}, got {(code, message)!r}")

    # The legal neighbour: the same call with its parenthesis closed.
    control = "fields fromMillis(epoch) as stamp, toMillis(fromMillis(epoch)) as millis"
    deadline = time.monotonic() + _budget(ctx, 180.0)
    rows = []
    while not rows:
        rows = _finished_rows(logs, group, window, control, deadline)
        if not rows:
            assert time.monotonic() < deadline, f"{control!r} never saw the event"
            time.sleep(2.0)  # a new event reaches Insights asynchronously
    assert len(rows) == 1 and rows[0].get("stamp") == "2020-09-13 12:26:40.456", (
        f"{control!r} on epoch=1600000000456: expected stamp '2020-09-13 12:26:40.456', "
        f"got {rows!r}")
    assert int(float(rows[0].get("millis", "nan"))) == 1600000000456, (
        f"{control!r} on epoch=1600000000456 gave {rows!r}")
    listed = _query_texts(logs, group)
    while not any(control in t for t in listed):
        assert time.monotonic() < deadline, (
            "the accepted control query never appeared in DescribeQueries for the group")
        time.sleep(2.0)
        listed = _query_texts(logs, group)
    assert not [t for t in listed if refused in t or shifted in t], (
        f"a refused query was registered on the group beside the control: {listed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
