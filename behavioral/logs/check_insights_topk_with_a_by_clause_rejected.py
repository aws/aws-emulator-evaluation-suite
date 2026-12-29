"""insights-topk-with-a-by-clause-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-topk-with-a-by-clause-rejected"
GROUP = "logs-insights-grammar"
SERVICES = ["logs"]

_DONE = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
_QID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# Frequencies 3, 2 and 1 leave no tie at k = 2.
_HITS = [("GET", "eu"), ("GET", "us"), ("GET", "eu"), ("PUT", "us"), ("PUT", "eu"), ("DELETE", "us")]
_TOPK = "topk(2, verb) as top"
_HINT = ("topk does not support group-by. Use: stats count(*) as cnt by <field>, <group_field> "
         "| sort cnt desc | head <k>")


def _keep_if_absent(delete):
    """Run ``delete``; only a group that no longer exists is tolerated."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal(logs, **request):
    """(code, leading message) StartQuery refuses ``request`` with; an accepted query raises."""
    try:
        started = logs.start_query(**request)
    except ClientError as exc:
        err = exc.response["Error"]
        # The service closes its message with the request envelope, whose request id varies.
        found = re.fullmatch(r"(.*) \(Service: AWSLogs; Status Code: 400; Error Code: (\w+); "
                             r"Request ID: [0-9a-f-]{36}; Proxy: null\)", err["Message"], re.S)
        if found and found.group(2) == err["Code"]:
            return err["Code"], found.group(1)
        return err["Code"], err["Message"]
    raise AssertionError(f"StartQuery accepted {request['queryString']!r}: {started!r}")


def _span(message):
    """The ([start,end]) offsets the compile error cites, as a pair of ints."""
    found = re.search(r"\(\[(\d+),(\d+)\]\)$", message)
    assert found, f"the refusal cites no clause span: {message!r}"
    return int(found.group(1)), int(found.group(2))


def _rows(logs, group, text, span, deadline):
    """The query id and the field maps of each row once ``text`` reaches a terminal status."""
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
    return qid, [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in got["results"]]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """stats topk cannot be grouped: topk with `by` is refused with MalformedQueryException citing the
    topk clause and starts no query, while the same topk without `by` returns the k most frequent values.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqtopk-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _keep_if_absent(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="hits")
    base = int(time.time() * 1000) - 20_000
    logs.put_log_events(logGroupName=group, logStreamName="hits", logEvents=[
        {"timestamp": base + i * 100, "message": json.dumps({"verb": v, "zone": z})}
        for i, (v, z) in enumerate(_HITS)])
    span = (base // 1000 - 300, base // 1000 + 300)
    left = ctx.time_left()
    deadline = time.monotonic() + (150 if left is None else max(30.0, min(150.0, left - 60)))

    while True:
        _, seen = _rows(logs, group, "stats count(*) as n", span, deadline)
        if seen and seen[0].get("n") == str(len(_HITS)):
            break
        assert time.monotonic() < deadline, f"only {seen!r} of {len(_HITS)} events became queryable"
        time.sleep(2)

    counts: dict = {}
    for verb, _ in _HITS:
        counts[verb] = counts.get(verb, 0) + 1
    top_two = dict(sorted(counts.items(), key=lambda kv: -kv[1])[:2])
    _, plain = _rows(logs, group, f"stats {_TOPK}", span, deadline)
    got = {r.get("verb"): int(r.get("top", "-1")) for r in plain}
    assert len(plain) == 2 and got == top_two, (
        f"stats {_TOPK} returned {plain!r}; the two most frequent verbs are {top_two!r}"
    )

    texts = [f"stats {_TOPK} by zone", f"filter ispresent(verb) | stats {_TOPK} by zone"]
    spans = []
    for text in texts:
        code, message = _refusal(logs, logGroupName=group, startTime=span[0], endTime=span[1],
                                 queryString=text)
        start, end = _span(message)
        spans.append(start)
        assert (code, message) == ("MalformedQueryException", f"{_HINT}: topk ([{start},{end}])"), (
            f"{text!r} was refused with {(code, message)!r}"
        )
        assert end - start == len(_TOPK) - 1, f"span [{start},{end}] does not cover {_TOPK!r}"
    shift = texts[1].index(_TOPK) - texts[0].index(_TOPK)
    assert spans[1] - spans[0] == shift, f"spans {spans!r} do not move with the clause offset {shift}"

    # An accepted query grouped by the same field runs after the refusals; once DescribeQueries
    # lists it, the same listing shows whether either refused text was started.
    grouped = "stats count(*) as n by zone"
    grouped_id, by_zone = _rows(logs, group, grouped, span, deadline)
    zones: dict = {}
    for _, zone in _HITS:
        zones[zone] = zones.get(zone, 0) + 1
    got_zones = {r.get("zone"): int(r.get("n", "-1")) for r in by_zone}
    assert got_zones == zones, f"{grouped!r} returned {by_zone!r}; the per-zone counts are {zones!r}"
    while True:
        listed = {q["queryId"]: q.get("queryString", "")
                  for page in logs.get_paginator("describe_queries").paginate(logGroupName=group)
                  for q in page["queries"]}
        if grouped_id in listed:
            break
        assert time.monotonic() < deadline, f"DescribeQueries never listed the accepted {grouped!r}"
        time.sleep(2)
    # The listed text is the submitted query, after any source clause the service prefixes.
    assert listed[grouped_id].endswith(grouped), (
        f"DescribeQueries lists {grouped_id} as {listed[grouped_id]!r}"
    )
    started = sorted(t for t in listed.values() if any(t.endswith(r) for r in texts))
    assert started == [], f"refused queries were recorded as started: {started!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
