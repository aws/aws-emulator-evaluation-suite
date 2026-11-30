"""insights-dedup-followed-by-a-command-other-than-limit-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-dedup-followed-by-a-command-other-than-limit-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_STOPPED = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
_SUFFIX = re.compile(r" \(Service: AWSLogs; Status Code: 400; Error Code: (\w+); Request ID: [0-9a-f-]{36}; Proxy: null\)$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message without the per-request suffix) of the error ``fn`` raises; success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        code, message = err.get("Code", ""), err.get("Message", "")
        tail = _SUFFIX.search(message)
        assert tail and tail.group(1) == code, f"message lacks the AWSLogs suffix for {code}: {message!r}"
        return code, message[: tail.start()]
    raise AssertionError(f"StartQuery accepted a query AWS refuses: {answer!r}")


def _complete(ctx, logs, group: str, query: str) -> list[dict]:
    now = int(time.time())
    qid = logs.start_query(
        logGroupName=group, startTime=now - 1800, endTime=now + 600, queryString=query
    )["queryId"]
    deadline = time.monotonic() + min(90.0, ctx.time_left() or 90.0)
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _STOPPED:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{query!r} remained {got['status']!r}")
        time.sleep(1.0)
    assert got["status"] == "Complete", f"{query!r} finished {got['status']!r}"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in got["results"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartQuery refuses stats, sort, fields or filter after dedup, starting no query, while the
    same dedup followed by limit, the one command allowed after it, returns one row per value.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Dedup.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-dedup-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="edge")
    t = int(time.time() * 1000) - 120_000
    zones = ["red", "blue", "red", "green", "blue", "red"]
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="edge",
        logEvents=[{"timestamp": t + 500 * i, "message": f"zone={z} seq={i}"} for i, z in enumerate(zones)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events refused: {put['rejectedLogEventsInfo']!r}"

    head = "parse @message 'zone=* seq=*' as zone, seq | sort seq desc | dedup zone"
    now = int(time.time())

    def _start(text):
        return lambda: logs.start_query(
            logGroupName=group, startTime=now - 1800, endTime=now + 600, queryString=text
        )

    got = _refusal(_start(f"{head} | stats count(*) as n by zone"))
    assert got == ("MalformedQueryException", "Compile Error - Dedup cannot be used before stats"), (
        f"stats after dedup was refused with {got!r}"
    )

    # sort after dedup is a parse error at the sort token; the service counts positions in its
    # own rewritten text, so two queries are compared by how far apart their sort tokens sit.
    long_q, short_q = f"{head} | sort zone asc", "dedup @logStream | sort @timestamp desc"
    spots = []
    for text in (long_q, short_q):
        code, message = _refusal(_start(text))
        found = re.fullmatch(r"unexpected symbol found sort at line 1 and position (\d+)", message)
        pos = found.group(1) if found else "<none>"
        assert (code, message) == (
            "MalformedQueryException", f"unexpected symbol found sort at line 1 and position {pos}"
        ), f"sort after dedup in {text!r} was refused with {(code, message)!r}"
        spots.append(int(pos))
    shift = long_q.rindex("| sort") + 2 - (short_q.rindex("| sort") + 2)
    assert spots[0] - spots[1] == shift, (
        f"error positions {spots!r} are not {shift} characters apart like the sort tokens"
    )

    # fields and filter after dedup are refused the same way, at the same position as the sort
    # token above, since each command starts where sort did.
    for command, tail in (("fields", "fields zone, seq"), ("filter", "filter zone = 'red'")):
        got = _refusal(_start(f"{head} | {tail}"))
        assert got == (
            "MalformedQueryException",
            f"unexpected symbol found {command} at line 1 and position {spots[0]}",
        ), (
            f"{command} after dedup was refused with {got!r}"
        )
    listed = logs.describe_queries(logGroupName=group)["queries"]
    assert listed == [], f"a refused query left {len(listed)} query record(s): {listed!r}"

    # The legal neighbour: limit is the one command allowed after dedup.
    rows: list[dict] = []
    for _ in range(15):
        rows = _complete(ctx, logs, group, f"{head} | limit 10")
        if len(rows) == 3:
            break
        time.sleep(2.0)
    picked = sorted((r["zone"], r["seq"]) for r in rows)
    assert picked == [("blue", "4"), ("green", "3"), ("red", "5")], (
        f"dedup zone after sorting seq desc kept {picked!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
