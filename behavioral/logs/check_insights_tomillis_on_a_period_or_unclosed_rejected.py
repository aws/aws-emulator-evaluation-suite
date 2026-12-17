"""insights-tomillis-on-a-period-or-unclosed-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-tomillis-on-a-period-or-unclosed-rejected"
GROUP = "insights-grammar"
SERVICES = ["logs"]

_ON_PERIOD = "fields toMillis(5m) as ms"
_UNCLOSED = "fields toMillis(@timestamp as ms"
_FLOORED = "fields seq, toMillis(datefloor(@timestamp, 5m)) as ms | sort seq asc"
_CLOSED = "fields seq, toMillis(@timestamp) as ms | sort seq asc"
_SPAN = re.compile(r"\(\[(\d+),(\d+)\]\)$")


def _wait_s(ctx, cap: float) -> float:
    """A wait bound: ``cap`` seconds, trimmed to what the runner has left, at least 20."""
    left = ctx.time_left()
    return cap if left is None else max(20.0, min(cap, left - 45.0))


def _drop(logs, group: str) -> None:
    try:
        logs.delete_log_group(logGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal(call) -> tuple[str, str]:
    """(code, statement) of the refused ``call``; acceptance fails the check."""
    try:
        got = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], (err.get("Message") or "").split(" (Service: ", 1)[0]
    raise AssertionError(f"StartQuery accepted a query AWS refuses: {got!r}")


def _rows(logs, ctx, group: str, window: tuple, text: str) -> list[dict]:
    """The rows ``text`` returns once complete, without the @ptr column."""
    qid = logs.start_query(logGroupName=group, startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    stop = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{text!r} still {res['status']!r} when its wait ended")
        time.sleep(1.0)
    assert res["status"] == "Complete", f"{text!r} finished as {res['status']!r}"
    return [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in res["results"]]


def _texts(logs, group: str) -> list[str]:
    """Every query string DescribeQueries holds for ``group``."""
    out, token = [], None
    while True:
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        out += [q.get("queryString") or "" for q in page["queries"]]
        token = page.get("nextToken")
        if not token:
            return out


def _holds(texts: list[str], text: str) -> bool:
    return any(t == text or t.endswith(f" | {text}") for t in texts)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """toMillis(5m) is refused as Too Many Arguments and an unclosed toMillis( call by position,
    both MalformedQueryException with no query run, while toMillis of a floored timestamp runs.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-tomillis-period-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop(logs, g))
    logs.create_log_stream(logGroupName=group, logStreamName="ticks")
    base = int(time.time() * 1000) - 90_000
    stamps = [base + 1_777 * i + 3 for i in range(3)]
    put = logs.put_log_events(
        logGroupName=group, logStreamName="ticks",
        logEvents=[{"timestamp": ts, "message": json.dumps({"seq": i})} for i, ts in enumerate(stamps)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events refused: {put['rejectedLogEventsInfo']!r}"
    window = (base // 1000 - 600, int(time.time()) + 300)

    def start(text):
        return lambda: logs.start_query(logGroupName=group, startTime=window[0],
                                        endTime=window[1], queryString=text)

    # A period is not a timestamp: AWS counts it as an extra argument. The span covers the whole
    # command, offset by the source clause the service puts ahead of the query.
    code, stated = _refusal(start(_ON_PERIOD))
    found = _SPAN.search(stated)
    assert code == "MalformedQueryException" and found, f"toMillis(5m): got {code!r} {stated!r}"
    begin = int(found.group(1))
    want = ("MalformedQueryException", f"Too Many Arguments ([{begin},{begin + len(_ON_PERIOD) - 1}])")
    assert (code, stated) == want, f"toMillis(5m): expected {want!r}, got {(code, stated)!r}"

    # The unclosed call fails where the parser meets `as`, at the same offset into the query.
    code, stated = _refusal(start(_UNCLOSED))
    at = begin + _UNCLOSED.index(" as ") + 1
    want = ("MalformedQueryException", f"unexpected symbol found as at line 1 and position {at}")
    assert (code, stated) == want, f"unclosed toMillis(: expected {want!r}, got {(code, stated)!r}"

    # Ingested events become queryable asynchronously; count until all are seen.
    for attempt in range(12):
        seen = _rows(logs, ctx, group, window, "stats count(*) as n")
        if seen and seen[0].get("n") == str(len(stamps)):
            break
        assert attempt < 11, f"events never all became queryable; last count {seen!r}"
        time.sleep(2.0)

    rows = _rows(logs, ctx, group, window, _FLOORED)
    got = [(r.get("seq"), float(r.get("ms", "nan"))) for r in rows]
    want_rows = [(str(i), float(ts - ts % 300_000)) for i, ts in enumerate(stamps)]
    assert got == want_rows, f"toMillis(datefloor(@timestamp, 5m)): expected {want_rows!r}, got {got!r}"

    rows = _rows(logs, ctx, group, window, _CLOSED)
    got = [(r.get("seq"), float(r.get("ms", "nan"))) for r in rows]
    want_rows = [(str(i), float(ts)) for i, ts in enumerate(stamps)]
    assert got == want_rows, f"toMillis(@timestamp) closed: expected {want_rows!r}, got {got!r}"

    texts = _texts(logs, group)
    assert _holds(texts, _FLOORED), f"the accepted query is not listed: {texts!r}"
    refused = [t for t in (_ON_PERIOD, _UNCLOSED) if _holds(texts, t)]
    assert refused == [], f"refused queries were recorded: {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
