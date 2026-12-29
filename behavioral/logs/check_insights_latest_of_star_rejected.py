"""insights-latest-of-star-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-latest-of-star-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_FINAL = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_END = "; Proxy: null)"


def _teardown(undo, *not_found):
    """A cleanup that raises unless ``undo`` succeeds or answers one of ``not_found``."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _refused(logs, group, window, query):
    """StartQuery's (code, message) for ``query``; a query it accepts is stopped and fails the check."""
    try:
        resp = logs.start_query(
            logGroupName=group, startTime=window[0], endTime=window[1], queryString=query
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    logs.stop_query(queryId=resp["queryId"])
    raise AssertionError(f"StartQuery accepted {query!r} as query {resp['queryId']!r}")


def _assert_malformed(code, message, query, text):
    """The refusal is MalformedQueryException whose message is ``text`` and the service tail."""
    head = (
        f"{text} (Service: AWSLogs; Status Code: 400; "
        "Error Code: MalformedQueryException; Request ID: "
    )
    assert code == "MalformedQueryException" and message.startswith(head) and message.endswith(_END), (
        f"{query!r} was refused with {code!r} {message!r}; expected text {text!r}"
    )
    inner = message[len(head):-len(_END)]
    assert _UUID.fullmatch(inner), f"{query!r}: the refusal's request id {inner!r} is not a UUID"


def _rows(logs, group, window, query, budget):
    """Rows of ``query`` once it is Complete, as field-to-value dicts without @ptr."""
    qid = logs.start_query(
        logGroupName=group, startTime=window[0], endTime=window[1], queryString=query
    )["queryId"]
    assert _UUID.fullmatch(qid or ""), f"StartQuery returned queryId {qid!r}"
    stop = time.monotonic() + budget
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _FINAL:
            break
        assert time.monotonic() < stop, f"{query!r} still {res['status']!r} after {budget:.0f}s"
        time.sleep(1)
    assert res["status"] == "Complete", f"{query!r} ended {res['status']!r}"
    return [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in res["results"]]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """latest() needs a field: latest(*) is refused as a query that cannot be compiled and starts
    nothing, while count(*) beside latest(reading) by unit returns each unit's count and newest value.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lateststar-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="gauges")

    # Per unit, the newest reading is neither the largest nor the smallest of its readings.
    t0 = int(time.time() * 1000) - 120_000
    readings = [("pump", 70), ("fan", 12), ("pump", 95), ("fan", 30), ("pump", 40), ("fan", 18)]
    events = [
        {"timestamp": t0 + i * 1000, "message": json.dumps({"unit": u, "reading": r})}
        for i, (u, r) in enumerate(readings)
    ]
    put = logs.put_log_events(logGroupName=group, logStreamName="gauges", logEvents=events)
    assert not put.get("rejectedLogEventsInfo"), f"events rejected: {put['rejectedLogEventsInfo']!r}"
    now = int(time.time())
    window = (now - 900, now + 60)
    newest, counts = {}, {}
    for u, r in readings:
        newest[u] = r
        counts[u] = counts.get(u, 0) + 1

    bad = "stats latest(*) as last by unit"
    code, message = _refused(logs, group, window, bad)
    _assert_malformed(code, message, bad, "Query cannot be compiled")
    listed = logs.describe_queries(logGroupName=group)["queries"]
    assert listed == [], f"the refused query must start nothing, DescribeQueries listed {listed!r}"

    good = "stats latest(reading) as last, count(*) as n by unit | sort unit asc"
    want = [{"unit": u, "last": str(newest[u]), "n": str(counts[u])} for u in sorted(newest)]
    left = ctx.time_left()
    budget = 150.0 if left is None else max(20.0, min(150.0, left - 40.0))
    until = time.monotonic() + budget
    while True:
        got = _rows(logs, group, window, good, budget)
        if got == want or time.monotonic() >= until:
            break
        time.sleep(2)  # ingested events become queryable shortly after the put
    assert got == want, f"{good!r} returned {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
