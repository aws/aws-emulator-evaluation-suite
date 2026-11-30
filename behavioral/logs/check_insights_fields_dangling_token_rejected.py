"""insights-fields-dangling-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-fields-dangling-token-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_TAIL = re.compile(
    r" \(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
    r"Request ID: ([0-9a-f-]{36}); Proxy: null\)$"
)


def _gone_ok(fn, *gone):
    """Cleanup that tolerates only the listed not-found codes and raises on anything else."""

    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


def _refusal_of(fn):
    """The (code, message) pair ``fn`` is refused with; success raises with what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message") or ""
    raise AssertionError(f"StartQuery took a malformed query and answered {answer!r}")


def _eof_message(line, column, message):
    """The end-of-input parse error at ``line``/``column`` in its service envelope."""
    found = _TAIL.search(message)
    rid = found.group(1) if found else "<no request id>"
    return (
        f"unexpected symbol found <EOF> at line {line} and position {column} (Service: AWSLogs; "
        f"Status Code: 400; Error Code: MalformedQueryException; Request ID: {rid}; Proxy: null)"
    )


def _rows(logs, qid, budget_s=90.0):
    """Rows of query ``qid`` as dicts, once it reaches a terminal status (which must be Complete)."""
    stop = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            assert res["status"] == "Complete", f"query ended {res['status']!r}, not Complete"
            return [{f["field"]: f["value"] for f in row} for row in res["results"]]
        if time.monotonic() > stop:
            raise AssertionError(f"query still {res['status']!r} after {budget_s}s")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A fields command ending in a comma, a bare `as` or nothing is refused at the end of its line,
    while the same projection without the dangling token returns the seeded events.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Fields.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-fieldseof-")
    tag = ctx.unique_name("proj")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="app")
    lines = [f"{tag} step {n} done" for n in range(1, 4)]
    stamp = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName="app",
        logEvents=[{"timestamp": stamp + i, "message": m} for i, m in enumerate(lines)],
    )
    start, end = stamp // 1000 - 300, stamp // 1000 + 300

    def start_query(text):
        return logs.start_query(logGroupName=group, startTime=start, endTime=end, queryString=text)

    # The malformed command sits on line 2, where the reported position counts from that line.
    head = f"filter @message like /{tag}/\n"
    for tail in ("| fields @message,", "| fields @message as", "| fields"):
        code, message = _refusal_of(lambda t=tail: start_query(head + t))
        want = _eof_message(2, len(tail), message)
        assert (code, message) == ("MalformedQueryException", want), (
            f"{tail!r} drew {(code, message)!r}, expected MalformedQueryException {want!r}"
        )

    # Legal neighbours: the same projections completed. Ingestion is asynchronous, so re-run.
    started = []
    plain = []
    for attempt in range(10):
        started.append(start_query(head + "| fields @message")["queryId"])
        plain = _rows(logs, started[-1])
        if len(plain) == len(lines):
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))  # poll-interval: backs off from 2 s while events land
    assert sorted(r.get("@message") for r in plain) == lines, (
        f"fields @message returned {sorted(r.get('@message') for r in plain)!r}, expected {lines!r}"
    )

    started.append(start_query(head + "| fields @message as text, @logStream")["queryId"])
    aliased = _rows(logs, started[-1])
    assert sorted((r.get("text"), r.get("@logStream")) for r in aliased) == [(m, "app") for m in lines], (
        f"aliased projection returned {aliased!r}, expected each line as text with @logStream app"
    )
    assert all("@message" not in r for r in aliased), (
        f"an aliased field must appear only under its alias, got {aliased!r}"
    )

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
