"""insights-abs-call-as-sort-key-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-abs-call-as-sort-key-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_RID = re.compile(r".* \(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
                  r"Request ID: ([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}); "
                  r"Proxy: null\)", re.S)
# The parser reports an offset into the query it compiles, which places a source clause of 50
# characters and then the log group's name ahead of the text the caller sent.
_SOURCE_PREFIX = 50
_DELTAS = {"k1": -9, "k2": 2, "k3": -5, "k4": 7}
_SORT_ON_CALL = "fields k, d | sort abs(d) desc"
_SORT_ON_ALIAS = "fields k, abs(d) as m | sort m desc"


def _drop_group(logs, name):
    """Delete the log group; only its own not-found answer means it is already gone."""
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _wait_s(ctx, ceiling):
    """A wait bounded by ``ceiling`` and by what the runner still leaves this check."""
    left = ctx.time_left()
    return ceiling if left is None else max(15.0, min(ceiling, left - 30.0))


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that is accepted fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartQuery accepted a query AWS refuses and answered {answer!r}")


def _framed(statement, message):
    """``statement`` in the service's refusal framing; only its request id is read from message."""
    found = _RID.fullmatch(message or "")
    rid = found.group(1) if found else "<no request id>"
    return (f"{statement} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            f"Request ID: {rid}; Proxy: null)")


def _finished(logs, ctx, group, start, end, text):
    """Query id and rows (field -> value, no @ptr) of ``text`` once its query has finished."""
    qid = logs.start_query(logGroupName=group, startTime=start, endTime=end, queryString=text)["queryId"]
    assert _UUID.fullmatch(qid or ""), f"StartQuery gave a query id of length {len(qid or '')}, not a UUID"
    stop = time.monotonic() + _wait_s(ctx, 90.0)
    while True:
        out = logs.get_query_results(queryId=qid)
        if out["status"] not in ("Scheduled", "Running"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{text!r} was still {out['status']!r} when the wait ended")
        time.sleep(1)
    assert out["status"] == "Complete", f"{text!r} finished {out['status']!r}, not 'Complete'"
    return qid, [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in out["results"]]


def _query_ids(logs, group):
    """Every query id DescribeQueries reports for ``group``, over all pages."""
    ids, token = set(), None
    for _ in range(20):
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        ids.update(q["queryId"] for q in page.get("queries", []))
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("DescribeQueries kept returning a nextToken after 20 pages")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """sort takes a field, not abs(): a sort key written as abs(d) is refused at its parenthesis and
    starts no query, while abs(d) projected under an alias sorts the events by magnitude.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Sort.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-ins-abssort-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop_group(logs, g))
    logs.create_log_stream(logGroupName=group, logStreamName="deltas")

    base = int(time.time() * 1000) - 20_000
    put = logs.put_log_events(
        logGroupName=group, logStreamName="deltas",
        logEvents=[{"timestamp": base + i, "message": json.dumps({"k": k, "d": v})}
                   for i, (k, v) in enumerate(_DELTAS.items())],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"
    start, end = base // 1000 - 600, int(time.time()) + 600

    code, message = _refusal(lambda: logs.start_query(
        logGroupName=group, startTime=start, endTime=end, queryString=_SORT_ON_CALL))
    at = _SOURCE_PREFIX + len(group) + _SORT_ON_CALL.index("(")
    want = _framed(f"unexpected symbol found ( at line 1 and position {at}", message)
    assert (code, message) == ("MalformedQueryException", want), (
        f"{_SORT_ON_CALL!r}: expected {('MalformedQueryException', want)!r}, got {(code, message)!r}"
    )

    # The legal neighbour: the same magnitude, projected first and sorted by its alias. Ingestion
    # makes new events queryable after a short delay, so it is re-run until all of them are seen.
    accepted = set()
    stop = time.monotonic() + _wait_s(ctx, 180.0)
    for attempt in range(15):
        qid, rows = _finished(logs, ctx, group, start, end, _SORT_ON_ALIAS)
        accepted.add(qid)
        if len(rows) == len(_DELTAS):
            break
        if attempt == 14 or time.monotonic() > stop:
            raise AssertionError(f"expected {len(_DELTAS)} rows from {_SORT_ON_ALIAS!r}, last {rows!r}")
        time.sleep(2)
    order = [r.get("k") for r in rows]
    want_order = sorted(_DELTAS, key=lambda k: abs(_DELTAS[k]), reverse=True)
    assert order == want_order, f"sort by the abs() alias gave {order!r}; expected {want_order!r}"
    mags = [float(r["m"]) for r in rows]
    assert mags == [float(abs(_DELTAS[k])) for k in want_order], f"abs(d) values {mags!r}"

    # The refused text never became a query: the group lists exactly the accepted runs.
    stop = time.monotonic() + _wait_s(ctx, 60.0)
    while True:
        listed = _query_ids(logs, group)
        if accepted <= listed or time.monotonic() > stop:
            break
        time.sleep(2)
    assert listed == accepted, (
        f"DescribeQueries lists {len(listed)} queries for the group; {len(accepted)} were accepted, "
        f"{len(listed - accepted)} unknown and {len(accepted - listed)} missing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
