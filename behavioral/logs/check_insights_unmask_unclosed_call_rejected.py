"""insights-unmask-unclosed-call-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-unmask-unclosed-call-rejected"
GROUP = "insights"
SERVICES = ["logs"]

# Logs Insights reports positions in the query it rewrites to scope the log group: that prefix is
# 50 characters plus the group's name.
_PREFIX_CHARS = 50
_ENVELOPE = "(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; Request ID: "
_TRAILER = "; Proxy: null)"
_REQUEST_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _cleanup(fn, *absent):
    """A teardown calling ``fn``; any error but the resource's own not-found code propagates."""

    def go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _refusal(logs, **request):
    """(code, message) of StartQuery's refusal of ``request``; a query that starts fails the check."""
    try:
        began = logs.start_query(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    logs.stop_query(queryId=began["queryId"])
    raise AssertionError(f"StartQuery accepted {request['queryString']!r} as query {began['queryId']!r}")


def _complete_rows(logs, query_id, budget_s=90.0):
    """The rows of a finished query as field->value maps, without @ptr; it must end Complete."""
    deadline = time.monotonic() + budget_s
    while True:
        page = logs.get_query_results(queryId=query_id)
        if page["status"] not in ("Scheduled", "Running"):
            assert page["status"] == "Complete", f"query ended {page['status']!r}, expected Complete"
            return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in page["results"]]
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {page['status']!r} after {budget_s}s")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A query whose unmask( call is never closed is refused at StartQuery as an unexpected end of
    input at the query's last position, while the closed call returns each event's original text.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Unmask.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-unmaskopen-")
    stream = "app"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_cleanup(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    lines = ["order 41 accepted", "order 42 rejected by rule r7", "order 43 shipped to depot"]
    now_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": now_ms + i, "message": text} for i, text in enumerate(lines)],
    )
    window = {"logGroupName": group, "startTime": now_ms // 1000 - 600, "endTime": now_ms // 1000 + 600}

    # The legal neighbour: the same call, closed. Events reach Insights asynchronously, so the
    # query is re-run with backoff until it sees every seeded line.
    closed = "fields unmask(@message) as original"
    accepted, rows = [], []
    for attempt in range(10):
        qid = logs.start_query(queryString=closed, **window)["queryId"]
        assert isinstance(qid, str) and _REQUEST_ID.fullmatch(qid), f"StartQuery returned queryId {qid!r}, not a UUID"
        assert qid not in accepted, f"StartQuery returned the queryId of an earlier query on attempt {attempt + 1}"
        accepted.append(qid)
        rows = _complete_rows(logs, qid)
        if len(rows) == len(lines):
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))  # poll-interval: backs off while events land
    got = sorted(r.get("original") for r in rows)
    assert got == sorted(lines), f"{closed!r} returned {got!r}, expected the seeded lines {sorted(lines)!r}"

    unclosed = "fields unmask(@message"
    code, message = _refusal(logs, queryString=unclosed, **window)
    end_position = _PREFIX_CHARS + len(group) + len(unclosed)
    head = f"unexpected symbol found <EOF> at line 1 and position {end_position} {_ENVELOPE}"
    assert code == "MalformedQueryException", f"{unclosed!r} drew {code!r}, expected MalformedQueryException"
    assert message.startswith(head) and message.endswith(_TRAILER), (
        f"{unclosed!r} was refused with {message!r}, expected {head!r}<request id>{_TRAILER!r}"
    )
    rid = message[len(head):-len(_TRAILER)]
    assert _REQUEST_ID.fullmatch(rid), f"the refusal's request id {rid!r} is not a UUID"

    # The refusal started nothing: the group's query history holds the accepted queries only.
    texts, ids = [], set()
    for _ in range(10):
        history = logs.describe_queries(logGroupName=group).get("queries", [])
        ids = {q["queryId"] for q in history}
        texts = [q.get("queryString", "") for q in history]
        if set(accepted) <= ids:
            break
        time.sleep(2.0)
    assert set(accepted) <= ids, f"{len(set(accepted) - ids)} accepted queries missing from DescribeQueries"
    assert not any(t.endswith(unclosed) for t in texts), f"the refused query appears in the history: {texts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
