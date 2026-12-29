"""insights-stats-values-collects-each-groups-distinct-values."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-stats-values-collects-each-groups-distinct-values"
GROUP = "logs-insights-grammar"
SERVICES = ["logs"]

_DONE = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
_QID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# Request outcomes per service; one checkout event carries no `code` at all.
_EVENTS = [
    {"svc": "checkout", "code": "200"}, {"svc": "checkout", "code": "502"},
    {"svc": "checkout", "code": "200"}, {"svc": "checkout"}, {"svc": "checkout", "code": "200"},
    {"svc": "search", "code": "404"}, {"svc": "search", "code": "404"},
    {"svc": "billing", "code": "503"},
]


def _keep_if_absent(delete):
    """Run ``delete``; only a group that no longer exists is tolerated."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _finished(logs, group, text, span, deadline):
    """Field maps of each row once ``text`` reaches a terminal status over ``span``."""
    qid = logs.start_query(logGroupName=group, startTime=span[0], endTime=span[1],
                           queryString=text)["queryId"]
    assert _QID.fullmatch(qid), f"StartQuery returned queryId {qid!r}, not a UUID"
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _DONE:
            break
        assert time.monotonic() < deadline, f"{text!r} was still {got['status']!r} at its deadline"
        time.sleep(1)
    assert got["status"] == "Complete", f"{text!r} ended {got['status']!r}"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in got["results"]]


def _collected(text):
    """The members of one values() cell, which joins them with a comma and a space."""
    return text.split(", ")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """stats values(f) by k yields, per group, each distinct value of f exactly once, skipping events
    without f; without `by` it collects the distinct values across every event.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqvalues-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _keep_if_absent(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="requests")
    base = int(time.time() * 1000) - 20_000
    logs.put_log_events(logGroupName=group, logStreamName="requests", logEvents=[
        {"timestamp": base + i * 100, "message": json.dumps(e)} for i, e in enumerate(_EVENTS)])
    span = (base // 1000 - 300, base // 1000 + 300)

    want: dict = {}
    for e in _EVENTS:
        want.setdefault(e["svc"], set())
        if "code" in e:
            want[e["svc"]].add(e["code"])
    left = ctx.time_left()
    deadline = time.monotonic() + (150 if left is None else max(30.0, min(150.0, left - 60)))
    # Ingested events become queryable after a short delay; rerun until every event is counted.
    while True:
        seen = _finished(logs, group, "stats count(*) as n", span, deadline)
        if seen and seen[0].get("n") == str(len(_EVENTS)):
            break
        assert time.monotonic() < deadline, f"only {seen!r} of {len(_EVENTS)} events became queryable"
        time.sleep(2)

    rows = _finished(logs, group, "stats values(code) as codes by svc", span, deadline)
    by_svc = {r.get("svc"): r for r in rows}
    assert sorted(by_svc) == sorted(want), f"values() by svc returned groups {sorted(by_svc)!r}"
    for svc, codes in want.items():
        members = _collected(by_svc[svc].get("codes", ""))
        assert len(members) == len(set(members)), f"{svc}: values(code) repeated a member: {members!r}"
        assert set(members) == codes, f"{svc}: values(code) gave {members!r}; distinct codes are {sorted(codes)!r}"

    every = _finished(logs, group, "stats values(code) as codes", span, deadline)
    assert len(every) == 1, f"values() without by returned {len(every)} rows: {every!r}"
    members = _collected(every[0].get("codes", ""))
    union = set().union(*want.values())
    assert len(members) == len(union) and set(members) == union, (
        f"values(code) over all events gave {members!r}; the distinct codes are {sorted(union)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
