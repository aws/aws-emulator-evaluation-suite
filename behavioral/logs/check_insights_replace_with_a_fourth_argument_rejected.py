"""insights-replace-with-a-fourth-argument-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-replace-with-a-fourth-argument-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_RID = re.compile(r".* \(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
                  r"Request ID: ([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}); "
                  r"Proxy: null\)", re.S)
# The arity fault names its command as a [first,last] span of the query AWS compiles, which puts a
# 50-character source clause and then the log group's name ahead of the caller's text.
_SOURCE_PREFIX = 50
_WORDS = {"w1": "foo-moon", "w2": "zap", "w3": "oooo"}
_FOUR_ARGS = "fields k, replace(word, 'o', '0', 'x') as swapped"
_THREE_ARGS = "fields k, replace(word, 'o', '0') as swapped"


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
    """replace() takes exactly a field, a search value and a replacement: a fourth argument is refused
    as Too Many Arguments over the command's span and starts no query; three rewrite every match.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-ins-repl4-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop_group(logs, g))
    logs.create_log_stream(logGroupName=group, logStreamName="words")

    base = int(time.time() * 1000) - 20_000
    put = logs.put_log_events(
        logGroupName=group, logStreamName="words",
        logEvents=[{"timestamp": base + i, "message": json.dumps({"k": k, "word": w})}
                   for i, (k, w) in enumerate(_WORDS.items())],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"
    start, end = base // 1000 - 600, int(time.time()) + 600

    code, message = _refusal(lambda: logs.start_query(
        logGroupName=group, startTime=start, endTime=end, queryString=_FOUR_ARGS))
    first = _SOURCE_PREFIX + len(group)
    want = _framed(f"Too Many Arguments ([{first},{first + len(_FOUR_ARGS) - 1}])", message)
    assert (code, message) == ("MalformedQueryException", want), (
        f"{_FOUR_ARGS!r}: expected {('MalformedQueryException', want)!r}, got {(code, message)!r}"
    )

    # The legal neighbour, re-run until every event has been ingested and is visible to it.
    accepted = set()
    stop = time.monotonic() + _wait_s(ctx, 180.0)
    for attempt in range(15):
        qid, rows = _finished(logs, ctx, group, start, end, _THREE_ARGS)
        accepted.add(qid)
        if len(rows) == len(_WORDS):
            break
        if attempt == 14 or time.monotonic() > stop:
            raise AssertionError(f"expected {len(_WORDS)} rows from {_THREE_ARGS!r}, last {rows!r}")
        time.sleep(2)
    got = {r.get("k"): r.get("swapped") for r in rows}
    want_rows = {k: w.replace("o", "0") for k, w in _WORDS.items()}
    assert got == want_rows, f"replace() with three arguments gave {got!r}; expected {want_rows!r}"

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
