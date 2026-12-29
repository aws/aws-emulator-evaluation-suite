"""insights-display-of-an-aggregation-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-display-of-an-aggregation-rejected"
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


def _prefix_len(group, window):
    """Length of the source clause the service prepends; refusal spans count from its start."""
    return len(f'SOURCE "{group}" START={window[0] * 1000} END={window[1] * 1000 + 999} | ')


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
    """display takes fields, not aggregations: display count(*) is refused with the span of the display
    command and starts nothing, while the same count made by stats is shown by display, which drops
    every other stats column.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Display.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-dispagg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="gauges")

    # The units have different counts, so a count attached to the wrong unit shows.
    t0 = int(time.time() * 1000) - 120_000
    readings = [("pump", 70), ("fan", 12), ("pump", 95), ("pump", 40), ("fan", 18), ("pump", 55)]
    events = [
        {"timestamp": t0 + i * 1000, "message": json.dumps({"unit": u, "reading": r})}
        for i, (u, r) in enumerate(readings)
    ]
    put = logs.put_log_events(logGroupName=group, logStreamName="gauges", logEvents=events)
    assert not put.get("rejectedLogEventsInfo"), f"events rejected: {put['rejectedLogEventsInfo']!r}"
    now = int(time.time())
    window = (now - 900, now + 60)
    counts = {}
    for u, _r in readings:
        counts[u] = counts.get(u, 0) + 1

    lead = "fields unit | "
    bad = lead + "display count(*)"
    code, message = _refused(logs, group, window, bad)
    first = _prefix_len(group, window) + len(lead)
    last = first + len("display count(*)") - 1
    _assert_malformed(
        code, message, bad,
        f"No aggregation function expression allowed: displaycount(*) ([{first},{last}])",
    )
    listed = logs.describe_queries(logGroupName=group)["queries"]
    assert listed == [], f"the refused query must start nothing, DescribeQueries listed {listed!r}"

    good = "stats count(*) as n, max(reading) as top by unit | sort unit asc | display unit, n"
    want = [{"unit": u, "n": str(counts[u])} for u in sorted(counts)]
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
