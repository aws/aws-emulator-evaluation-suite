"""insights-count-distinct-wrong-arity-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-count-distinct-wrong-arity-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_FN = "count_distinct"
_TAIL = re.compile(
    r" \(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
    r"Request ID: ([0-9a-f-]{36}); Proxy: null\)$"
)
# Refusal spans count from the query as rewritten to scope it to the log group: 50 characters
# plus the group name precede the submitted text.
_SCOPE_CHARS = 50


def _undo(fn, *gone):
    """Run ``fn`` at cleanup; only the named not-found codes count as already gone."""

    def call():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _rejection(fn):
    """The error ``fn`` raised as (code, message); a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message") or ""
    raise AssertionError(f"StartQuery accepted a malformed aggregation, answering {answer!r}")


def _framed(text, message):
    """``text`` with the trailer CloudWatch Logs appends to a refused query."""
    found = _TAIL.search(message)
    rid = found.group(1) if found else "<no request id>"
    return (
        f"{text} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
        f"Request ID: {rid}; Proxy: null)"
    )


def _result(logs, qid, budget_s=90.0):
    """Rows of ``qid`` as dicts once it stops Scheduled/Running; the end state must be Complete."""
    stop = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            assert res["status"] == "Complete", f"query ended {res['status']!r}, not Complete"
            return [{f["field"]: f["value"] for f in row} for row in res["results"]]
        if time.monotonic() > stop:
            raise AssertionError(f"query still {res['status']!r} after {budget_s}s")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """stats count_distinct() with no field and with two fields is refused naming the arity and the
    call's span, while count_distinct(field) counts the distinct values of the seeded events.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-cntdistinct-")
    tag = ctx.unique_name("lvls")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="svc")
    levels = ["INFO", "WARN", "INFO", "ERROR", "DEBUG", "WARN", "INFO"]
    stamp = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName="svc",
        logEvents=[
            {"timestamp": stamp + i, "message": json.dumps({"run": tag, "lvl": lvl, "seq": i})}
            for i, lvl in enumerate(levels)
        ],
    )
    start, end = stamp // 1000 - 300, stamp // 1000 + 300

    def start_query(text):
        return logs.start_query(logGroupName=group, startTime=start, endTime=end, queryString=text)

    empty = f"stats {_FN}()"
    code, message = _rejection(lambda: start_query(empty))
    assert code == "MalformedQueryException", f"{empty!r} drew {code!r}, not MalformedQueryException"
    base = _SCOPE_CHARS + len(group)
    want = _framed(f"Too Few Arguments ([{base + empty.index(_FN)},{base + len(empty) - 1}])", message)
    assert message == want, f"{empty!r} refusal was {message!r}, expected {want!r}"

    pair = f"stats {_FN}(lvl, seq)"
    code, message = _rejection(lambda: start_query(pair))
    want = _framed(f"Too Many Arguments ([{base + pair.index(_FN)},{base + len(pair) - 1}])", message)
    assert (code, message) == ("MalformedQueryException", want), (
        f"{pair!r} drew {(code, message)!r}, expected MalformedQueryException {want!r}"
    )

    # Legal neighbour: one field. Ingestion is asynchronous, so re-run until every event counts.
    neighbour = (
        f"filter run = '{tag}' | stats {_FN}(lvl) as kinds, countDistinct(seq) as seqs, count(*) as n"
    )
    started, rows = [], []
    for attempt in range(10):
        started.append(start_query(neighbour)["queryId"])
        rows = _result(logs, started[-1])
        if rows and rows[0].get("n") == str(len(levels)):
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))  # poll-interval: backs off from 2 s while events land
    want_row = {"kinds": str(len(set(levels))), "seqs": str(len(levels)), "n": str(len(levels))}
    assert rows == [want_row], f"count_distinct over the seeded events gave {rows!r}, expected [{want_row!r}]"

    # The refused queries created nothing: the group lists exactly the queries that started.
    listed = set()
    for _ in range(10):
        listed = {q["queryId"] for q in logs.describe_queries(logGroupName=group).get("queries", [])}
        if set(started) <= listed:
            break
        time.sleep(2.0)
    assert listed == set(started), (
        f"DescribeQueries lists {len(listed)} queries for the group; {len(started)} were started "
        f"and {len(listed - set(started))} unexpected"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
