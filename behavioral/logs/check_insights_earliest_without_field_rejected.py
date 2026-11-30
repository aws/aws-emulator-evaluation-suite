"""insights-earliest-without-field-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-earliest-without-field-rejected"
GROUP = "insights-query"
SERVICES = ["logs"]

_FINAL_STATES = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _compile_failure(raw: str) -> str:
    """The generic compile refusal as the service words it, with the request id read from ``raw``."""
    pieces = raw.split("Request ID: ")
    rid = pieces[-1][:36] if len(pieces) > 1 else "<no id>"
    return ("Query cannot be compiled (Service: AWSLogs; Status Code: 400; "
            f"Error Code: MalformedQueryException; Request ID: {rid}; Proxy: null)")


def _rejection(logs, request):
    """StartQuery's (code, message); if it starts the query, stop it and fail."""
    try:
        resp = logs.start_query(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    logs.stop_query(queryId=resp["queryId"])
    raise AssertionError(f"{request['queryString']!r} started as query {resp!r}")


def _answer(logs, request, *, budget_s=90.0):
    """The rows of one query, polled until it completes."""
    qid = logs.start_query(**request)["queryId"]
    limit = time.monotonic() + budget_s
    while True:
        state = logs.get_query_results(queryId=qid)
        if state["status"] in _FINAL_STATES:
            assert state["status"] == "Complete", f"{request['queryString']!r}: {state!r}"
            return sorted(({c["field"]: c["value"] for c in r} for r in state["results"]),
                          key=lambda row: row.get("svc", ""))
        assert time.monotonic() < limit, f"{request['queryString']!r} left {state['status']!r}"
        time.sleep(1.5)


def _described(logs, group):
    """Query strings of every query DescribeQueries reports against ``group``."""
    found, args = [], {"logGroupName": group}
    while True:
        page = logs.describe_queries(**args)
        found.extend(entry.get("queryString") for entry in page.get("queries", []))
        nxt = page.get("nextToken")
        if not nxt:
            return found
        args["nextToken"] = nxt


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """earliest() needs a field: with none it is refused at StartQuery as uncompilable, while
    earliest(field) by group answers the value of each group's lowest-timestamp event.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-earliest-")
    stream = "deploys"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _cleanup_group(name=group):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_cleanup_group)
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    origin = int(time.time() * 1000) - 180_000
    # (offset seconds, service, release): written newest first, so the earliest event per
    # service is neither the first written nor the alphabetically first release.
    late = [(100, "api", "alpha"), (90, "web", "bravo"), (80, "api", "delta")]
    early = [(10, "web", "yankee"), (20, "api", "zulu")]

    def _put(batch):
        logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[
            {"timestamp": origin + off * 1000, "message": json.dumps({"svc": s, "release": r})}
            for off, s, r in sorted(batch)
        ])

    _put(late)
    _put(early)
    window = {"logGroupNames": [group], "startTime": origin // 1000 - 30,
              "endTime": origin // 1000 + 300}
    total = len(late) + len(early)

    # Freshly written events show up in queries eventually; poll until all are counted.
    pause, deadline = 2.0, time.monotonic() + 120
    while True:
        counted = _answer(logs, {**window, "queryString": "stats count(*) as events"})
        if counted == [{"events": str(total)}]:
            break
        if time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    assert counted == [{"events": str(total)}], f"not every event queryable: {counted!r}"

    legal = "stats earliest(release) as first_release by svc"
    rows = _answer(logs, {**window, "queryString": legal})
    events = late + early
    want = []
    for svc in sorted({s for _, s, _ in events}):
        oldest = min((e for e in events if e[1] == svc), key=lambda e: e[0])
        want.append({"svc": svc, "first_release": oldest[2]})
    assert rows == want, f"earliest(release) by svc gave {rows!r}, expected {want!r}"

    empty = "stats earliest() as first_release by svc"
    code, message = _rejection(logs, {**window, "queryString": empty})
    assert (code, message) == ("MalformedQueryException", _compile_failure(message)), (
        f"earliest() with no field answered {code!r} {message!r}")

    listed = _described(logs, group)
    assert any(q.endswith("| " + legal) for q in listed), f"accepted query not listed: {listed!r}"
    assert not any(q.endswith("| " + empty) for q in listed), f"refused query listed: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
