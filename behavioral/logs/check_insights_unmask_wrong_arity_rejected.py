"""insights-unmask-wrong-arity-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-unmask-wrong-arity-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_EMAIL_IDENTIFIER = "arn:aws:dataprotection::aws:data-identifier/EmailAddress"
_TAIL = re.compile(
    r" \(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
    r"Request ID: ([0-9a-f-]{36}); Proxy: null\)$"
)
_EMAIL = re.compile(r"buyer\d@example\.com")
# Refusal spans count from the query as rewritten to scope it to the log group: 50 characters
# plus the group name precede the submitted text.
_SCOPE_CHARS = 50


def _drop(fn, *gone):
    """A teardown that raises on every failure but the resource's own not-found codes."""

    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


def _refused(fn):
    """(code, message) of the refusal ``fn`` draws; an accepted call raises, naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message") or ""
    raise AssertionError(f"StartQuery accepted a query AWS refuses, answering {answer!r}")


def _wrapped(text, message):
    """``text`` inside the envelope CloudWatch Logs puts around a query refusal."""
    found = _TAIL.search(message)
    rid = found.group(1) if found else "<no request id>"
    return (
        f"{text} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
        f"Request ID: {rid}; Proxy: null)"
    )


def _finished(logs, qid, budget_s=90.0):
    """GetQueryResults for ``qid`` once the query leaves Scheduled and Running."""
    stop = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            assert res["status"] == "Complete", f"query {qid!r} ended {res['status']!r}, not Complete"
            return [{f["field"]: f["value"] for f in row} for row in res["results"]]
        if time.monotonic() > stop:
            raise AssertionError(f"query still {res['status']!r} after {budget_s}s")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Logs Insights refuses unmask() with no argument and with two, naming the arity and span,
    while unmask(@message) on the same group returns the original of each masked event.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Unmask.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-unmaskarity-")
    stream = "orders"
    tag = ctx.unique_name("ordr")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))
    logs.put_data_protection_policy(
        logGroupIdentifier=group,
        policyDocument=json.dumps(
            {
                "Name": "mask-mail",
                "Version": "2021-06-01",
                "Statement": [
                    {"Sid": "find", "DataIdentifier": [_EMAIL_IDENTIFIER],
                     "Operation": {"Audit": {"FindingsDestination": {}}}},
                    {"Sid": "hide", "DataIdentifier": [_EMAIL_IDENTIFIER],
                     "Operation": {"Deidentify": {"MaskConfig": {}}}},
                ],
            }
        ),
    )
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    # Masking applies at ingestion once the policy is live, which trails the put: wait until a
    # canary written to its own stream reads back masked before writing the graded events.
    logs.create_log_stream(logGroupName=group, logStreamName="canary")
    canary = "canary from probe@example.com"
    live = []
    for attempt in range(25):
        logs.put_log_events(
            logGroupName=group,
            logStreamName="canary",
            logEvents=[{"timestamp": int(time.time() * 1000), "message": canary}],
        )
        got = logs.get_log_events(logGroupName=group, logStreamName="canary", startFromHead=True)
        live = [e["message"] for e in got["events"] if e["message"] != canary]
        if live:
            break
        time.sleep(min(2.0 + attempt, 6.0))  # poll-interval: backs off from 2 s while the policy goes live
    assert live, "no canary event was ever stored masked after the data protection policy was put"

    originals = [f"{tag} order {n} placed by buyer{n}@example.com" for n in (1, 2, 3)]
    originals.append(f"{tag} order 4 placed anonymously")
    stamp = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": stamp + i, "message": m} for i, m in enumerate(originals)],
    )
    start, end = stamp // 1000 - 300, stamp // 1000 + 300

    def start_query(text):
        return logs.start_query(logGroupName=group, startTime=start, endTime=end, queryString=text)

    no_arg = "fields unmask()"
    code, message = _refused(lambda: start_query(no_arg))
    assert code == "MalformedQueryException", f"unmask() drew {code!r}, not MalformedQueryException"
    first = _SCOPE_CHARS + len(group) + no_arg.index("fields")
    want = _wrapped(f"Too Few Arguments ([{first},{first + len(no_arg) - 1}])", message)
    assert message == want, f"unmask() refusal was {message!r}, expected {want!r}"

    two_args = "fields unmask(@message, @message)"
    code, message = _refused(lambda: start_query(two_args))
    first = _SCOPE_CHARS + len(group) + two_args.index("fields")
    want = _wrapped(f"Too Many Arguments ([{first},{first + len(two_args) - 1}])", message)
    assert (code, message) == ("MalformedQueryException", want), (
        f"unmask with two arguments drew {(code, message)!r}, expected MalformedQueryException {want!r}"
    )

    # The legal neighbour: one argument. Ingestion is asynchronous, so re-run until all four land.
    neighbour = f"filter @message like /{tag}/ | fields @message as shown, unmask(@message) as plain"
    started, rows = [], []
    for attempt in range(10):
        started.append(start_query(neighbour)["queryId"])
        rows = _finished(logs, started[-1])
        if len(rows) == len(originals):
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))  # poll-interval: backs off from 2 s while events land
    assert sorted(r.get("plain") for r in rows) == sorted(originals), (
        f"unmask(@message) rows were {sorted(r.get('plain') for r in rows)!r}, expected {sorted(originals)!r}"
    )
    shown = {r["plain"]: r.get("shown") for r in rows}
    for original in originals[:3]:
        masked = _EMAIL.sub(lambda m: "*" * len(m.group(0)), original)
        assert shown[original] == masked, (
            f"@message for a protected event read {shown[original]!r}, expected {masked!r}"
        )
    assert shown[originals[3]] == originals[3], (
        f"an event with no address must read back unchanged, got {shown[originals[3]]!r}"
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
