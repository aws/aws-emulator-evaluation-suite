"""insights-bin-unknown-time-unit-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-bin-unknown-time-unit-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_BAD = "stats count(*) as n by bin(5parsecs) as slot | sort slot asc"
_GOOD = "stats count(*) as n by bin(5m) as slot | sort slot asc"
# A refusal of a different command whose end-of-input position is known, used to learn where
# the service starts counting positions.
_REFERENCE = "fields @message | display"
_EOF_TEXT = "unexpected symbol found <EOF> at line 1 and position {}"
_POSITION = re.compile(r"unexpected symbol found <EOF> at line 1 and position (\d+)")
_TAIL = re.compile(
    r"(?P<text>.*) \(Service: AWSLogs; Status Code: 400; Error Code: (?P<code>\w+); "
    r"Request ID: (?P<rid>[0-9A-Za-z-]+); Proxy: null\)"
)
_SLOT_S = 300
_FINISHED = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _undo_unless_gone(undo, *gone_codes: str):
    """Cleanup that calls ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartQuery accepted a query AWS refuses: {accepted!r}")


def _framed(text: str, code: str, message: str) -> str:
    """``text`` inside the service's error frame, carrying the request id the message names."""
    seen = _TAIL.fullmatch(message)
    rid = seen.group("rid") if seen else "<none>"
    return (
        f"{text} (Service: AWSLogs; Status Code: 400; Error Code: {code}; "
        f"Request ID: {rid}; Proxy: null)"
    )


def _settled(logs, query_id: str, ctx) -> dict:
    """GetQueryResults until the query reaches a final status; raises if it never does."""
    left = ctx.time_left()
    limit = 90.0 if left is None else max(5.0, min(90.0, left - 60.0))
    stop = time.monotonic() + limit
    while True:
        answer = logs.get_query_results(queryId=query_id)
        if answer["status"] in _FINISHED:
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"query stayed {answer['status']!r} for {limit:.0f}s")
        time.sleep(1.0)


def _slot_label(epoch_s: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S.000", time.gmtime(epoch_s))


def _listed(logs, group: str) -> list[str]:
    """Every query string DescribeQueries lists for ``group``."""
    found, token = [], None
    while True:
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        found += [q.get("queryString", "") for q in page.get("queries", [])]
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """`bin()` takes a period with a known time unit, so `bin(5parsecs)` is refused with
    MalformedQueryException spanning the call, while `bin(5m)` buckets the same events by 5 minutes.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqbinu-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _undo_unless_gone(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="ticks")
    now = int(time.time())
    first = (now - 3 * _SLOT_S) // _SLOT_S * _SLOT_S
    stamps = [first + 10, first + 20, first + _SLOT_S + 5, first + _SLOT_S + 15, first + _SLOT_S + 25]
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="ticks",
        logEvents=[{"timestamp": t * 1000, "message": f"tick {i}"} for i, t in enumerate(stamps)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"PutLogEvents rejected events: {put['rejectedLogEventsInfo']!r}"
    window = {"logGroupNames": [group], "startTime": first - _SLOT_S, "endTime": now + 60}

    reference = _refusal(lambda: logs.start_query(queryString=_REFERENCE, **window))
    at = _POSITION.match(reference[1])
    end_of_input = int(at.group(1)) if at else -1
    want = ("MalformedQueryException", _framed(_EOF_TEXT.format(end_of_input), reference[0], reference[1]))
    assert reference == want, (
        f"{_REFERENCE!r} was refused with {reference!r}; expected an end-of-input refusal"
    )
    origin = end_of_input - len(_REFERENCE)

    got = _refusal(lambda: logs.start_query(queryString=_BAD, **window))
    # The reported span runs from the call's first character to the last of its group-by alias.
    term = "bin(5parsecs) as slot"
    first_char = origin + _BAD.index(term)
    span = f"Too Few Arguments ([{first_char},{first_char + len(term) - 1}])"
    want = ("MalformedQueryException", _framed(span, got[0], got[1]))
    assert got == want, f"{_BAD!r} was refused with {got!r}; expected {want!r}"

    expected = [{"slot": _slot_label(first), "n": "2"}, {"slot": _slot_label(first + _SLOT_S), "n": "3"}]
    rows: list[dict] = []
    for _ in range(10):
        qid = logs.start_query(queryString=_GOOD, **window)["queryId"]
        answer = _settled(logs, qid, ctx)
        assert answer["status"] == "Complete", f"{_GOOD!r} ended {answer['status']!r}"
        rows = [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in answer["results"]]
        if rows == expected:
            break
        time.sleep(2.0)
    assert rows == expected, f"{_GOOD!r} returned {rows!r}; expected {expected!r}"

    queries: list[str] = []
    for _ in range(10):
        queries = _listed(logs, group)
        if any(q.endswith(_GOOD) for q in queries):
            break
        time.sleep(2.0)
    assert any(q.endswith(_GOOD) for q in queries), f"DescribeQueries does not list the query that ran: {queries!r}"
    strays = [q for q in queries if q.endswith(_BAD)]
    assert strays == [], f"the refused query was listed as started: {strays!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
