"""insights-concat-unterminated-literal-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-concat-unterminated-literal-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_FINAL = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
# The trailing status note some clients add to the message is not AWS's text; drop it if present.
_CLIENT_NOTE = re.compile(r" \(Service: [^()]*; Status Code: \d+; Error Code: [^()]*\)$")


def _cleanup(undo, *absent_codes: str):
    """A teardown step: an absent-resource code means done, every other error propagates."""

    def _step() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent_codes:
                return
            raise

    return _step


def _refused_with(logs, group: str, span, text: str):
    """StartQuery's (code, message minus any client-added note); a started query fails the check."""
    try:
        answer = logs.start_query(logGroupName=group, startTime=span[0], endTime=span[1], queryString=text)
    except ClientError as exc:
        return exc.response["Error"]["Code"], _CLIENT_NOTE.sub("", exc.response["Error"]["Message"])
    logs.stop_query(queryId=answer["queryId"])
    raise AssertionError(f"{text!r} was accepted as query {answer['queryId']!r}; it must be refused")


def _run_query(logs, group: str, span, text: str, wait_s: float) -> list[dict]:
    qid = logs.start_query(logGroupName=group, startTime=span[0], endTime=span[1], queryString=text)["queryId"]
    give_up = time.monotonic() + wait_s
    while True:
        page = logs.get_query_results(queryId=qid)
        if page["status"] in _FINAL:
            break
        assert time.monotonic() < give_up, f"{text!r} stayed {page['status']!r} past its wait"
        time.sleep(1)
    assert page["status"] == "Complete", f"{text!r} ended {page['status']!r}"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in page["results"]]


def _texts_on(logs, group: str) -> list[str]:
    out, nxt = [], None
    while True:
        args = {"logGroupName": group, "maxResults": 100}
        if nxt:
            args["nextToken"] = nxt
        resp = logs.describe_queries(**args)
        out.extend(q["queryString"] for q in resp["queries"])
        nxt = resp.get("nextToken")
        if not nxt:
            return out


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A concat() whose string literal never closes is refused as a token recognition error quoting the
    rest of the query from the opening quote, and one missing its closing parenthesis names the next
    token; neither starts, while the closed literal joins each event's field with the literal."""
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqquote-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_cleanup(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="edge")
    items = [{"pos": 1, "svc": "orders"}, {"pos": 2, "svc": "billing"}, {"pos": 3}]
    t_ms = int(time.time() * 1000) - 50_000
    put = logs.put_log_events(
        logGroupName=group, logStreamName="edge",
        logEvents=[{"timestamp": t_ms + n * 250, "message": json.dumps(it)} for n, it in enumerate(items)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events rejected: {put['rejectedLogEventsInfo']!r}"

    now = int(time.time())
    span = (now - 1500, now + 240)
    # The service compiles the query behind a source clause; error positions index that full text.
    lead = f'SOURCE "{group}" START={span[0] * 1000} END={span[1] * 1000 + 999} | '

    closed = "fields pos, concat(svc, '.v2') as tagged | sort pos asc"
    want = [{"pos": str(it["pos"]), "tagged": it.get("svc", "") + ".v2"} for it in items]
    remaining = ctx.time_left()
    wait_s = 120.0 if remaining is None else max(20.0, min(120.0, remaining - 60.0))
    give_up = time.monotonic() + wait_s
    rows = _run_query(logs, group, span, closed, wait_s)
    while len(rows) < len(want) and time.monotonic() < give_up:
        time.sleep(2)  # freshly written events reach queries shortly after the put; re-run until all do
        rows = _run_query(logs, group, span, closed, wait_s)
    assert rows == want, f"{closed!r} returned {rows!r}; expected {want!r}"

    open_quote = "fields pos, concat(svc, '.v2) as tagged | sort pos asc"
    quote_at = open_quote.index("'")
    no_paren = "fields pos, concat(svc as tagged"
    expectations = [
        (open_quote, f"token recognition error at: '{open_quote[quote_at:]}' at line 1 and position "
                     f"{len(lead) + quote_at}"),
        (no_paren, f"unexpected symbol found as at line 1 and position {len(lead) + no_paren.index(' as') + 1}"),
    ]
    for text, message in expectations:
        got = _refused_with(logs, group, span, text)
        assert got == ("MalformedQueryException", message), (
            f"{text!r}: expected {('MalformedQueryException', message)!r}, got {got!r}"
        )

    give_up = time.monotonic() + 60.0
    texts = _texts_on(logs, group)
    while lead + closed not in texts:
        assert time.monotonic() < give_up, f"the accepted query is not listed; DescribeQueries gave {texts!r}"
        time.sleep(2)
        texts = _texts_on(logs, group)
    leaked = [t for t in texts if t in {lead + text for text, _ in expectations}]
    assert leaked == [], f"a refused query was started: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
