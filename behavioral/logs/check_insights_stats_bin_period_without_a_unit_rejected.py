"""insights-stats-bin-period-without-a-unit-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-stats-bin-period-without-a-unit-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_DONE = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
_REFUSED = "stats count(*) as n by bin(5)"
# The legal neighbour: the same period with a pluralised unit abbreviation.
_ACCEPTED = "stats count(*) as n by bin(5mins) as slot | sort slot asc"
_BUCKET_S = 300


def _gone_ok(undo, *absent_codes: str):
    """Wrap a delete so only the resource's own absent codes are tolerated; anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartQuery accepted a query AWS refuses and returned {got!r}")


def _with_suffix(text: str, code: str, message: str) -> str:
    """``text`` followed by the service's error suffix, reusing the request id ``message`` names."""
    rid = message.rsplit("Request ID: ", 1)[-1].split(";", 1)[0] if "Request ID: " in message else "?"
    return (
        f"{text} (Service: AWSLogs; Status Code: 400; Error Code: {code}; "
        f"Request ID: {rid}; Proxy: null)"
    )


def _finish(logs, query_id: str, *, budget_s: float = 90.0) -> dict:
    """GetQueryResults until the query leaves Scheduled/Running; raises if it never does."""
    stop = time.monotonic() + budget_s
    while True:
        out = logs.get_query_results(queryId=query_id)
        if out["status"] in _DONE:
            return out
        if time.monotonic() > stop:
            raise AssertionError(f"query stayed {out['status']!r} for {budget_s}s")
        time.sleep(1.0)


def _buckets(logs, window: dict, want_total: int) -> list[tuple[str, str]]:
    """(slot, n) rows of the accepted query, re-run until its counts reach ``want_total``."""
    stop = time.monotonic() + 150.0
    while True:
        qid = logs.start_query(queryString=_ACCEPTED, **window)["queryId"]
        out = _finish(logs, qid)
        assert out["status"] == "Complete", f"{_ACCEPTED!r} ended {out['status']!r}, expected 'Complete'"
        rows = [{f["field"]: f["value"] for f in r} for r in out["results"]]
        pairs = [(r.get("slot"), r.get("n")) for r in rows]
        if sum(int(n or 0) for _, n in pairs) >= want_total or time.monotonic() > stop:
            return pairs
        time.sleep(2.0)


def _ran(logs, group: str) -> list[str]:
    """The query text of each query DescribeQueries lists for ``group``, after its SOURCE prefix."""
    texts, token = [], None
    while True:
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        texts.extend(q.get("queryString", "").split(" | ", 1)[-1] for q in page["queries"])
        token = page.get("nextToken")
        if not token:
            return texts


def _listed_with(logs, group: str, query: str) -> list[str]:
    """Poll DescribeQueries for ``group`` until ``query`` is listed; raises if it never is."""
    stop = time.monotonic() + 60.0
    while True:
        texts = _ran(logs, group)
        if query in texts:
            return texts
        if time.monotonic() > stop:
            raise AssertionError(f"DescribeQueries never listed {query!r}: {texts!r}")
        time.sleep(2.0)


def _slot(epoch_s: int) -> str:
    return datetime.fromtimestamp(epoch_s, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.000")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """`bin()` needs a period with a time unit: `bin(5)` is refused with MalformedQueryException
    naming the span of the call, while `bin(5mins)` groups the same events into 5-minute slots.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqbin-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _gone_ok(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="app")

    now_s = int(time.time())
    first = (now_s - 900) // _BUCKET_S * _BUCKET_S
    second = first + _BUCKET_S
    stamps = [first + 10, first + 20, second + 10]
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="app",
        logEvents=[{"timestamp": t * 1000, "message": f"tick {i}"} for i, t in enumerate(stamps)],
    )
    assert not put.get("rejectedLogEventsInfo"), (
        f"PutLogEvents rejected events: {put['rejectedLogEventsInfo']!r}"
    )
    start_s, end_s = first - _BUCKET_S, now_s + 60
    window = {"logGroupNames": [group], "startTime": start_s, "endTime": end_s}

    # The reported span counts characters of the query as the service rewrites it, behind a
    # SOURCE/START/END prefix naming the group and the window in milliseconds.
    prefix = f'SOURCE "{group}" START={start_s * 1000} END={end_s * 1000 + 999} | '
    begin = len(prefix) + _REFUSED.index("bin(")
    stop = len(prefix) + _REFUSED.rindex(")")
    got = _refusal(lambda: logs.start_query(queryString=_REFUSED, **window))
    expected = (
        "MalformedQueryException",
        _with_suffix(f"Too Few Arguments ([{begin},{stop}])", got[0], got[1]),
    )
    assert got == expected, f"{_REFUSED!r} was refused with {got!r}; expected {expected!r}"

    pairs = _buckets(logs, window, len(stamps))
    want = [(_slot(first), "2"), (_slot(second), "1")]
    assert pairs == want, f"{_ACCEPTED!r} returned slots {pairs!r}; expected {want!r}"

    texts = _listed_with(logs, group, _ACCEPTED)
    assert _REFUSED not in texts, f"the refused query was listed as run: {texts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
