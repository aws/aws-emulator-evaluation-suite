"""insights-count-distinct-outside-stats-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-count-distinct-outside-stats-rejected"
GROUP = "insights"
SERVICES = ["logs"]

# A refusal's span is counted in the query AWS scopes to the group: 50 characters plus its name.
_LEAD_CHARS = 50
_FRAME = "(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; Request ID: "
_CLOSE = "; Proxy: null)"
_ID_SHAPE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _guarded(fn, *missing):
    """Teardown running ``fn``; errors other than the listed not-found codes are raised."""

    def runner():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return runner


def _start_refused(logs, **request):
    """(code, message) of the StartQuery refusal; if the query starts the check fails."""
    try:
        resp = logs.start_query(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    logs.stop_query(queryId=resp["queryId"])
    raise AssertionError(f"StartQuery ran {request['queryString']!r} as {resp['queryId']!r}")


def _rows_when_done(logs, qid, budget_s=90.0):
    """Rows of ``qid`` once it stops running, @ptr removed; anything but Complete fails."""
    limit = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            assert res["status"] == "Complete", f"query {qid!r} finished {res['status']!r}"
            return [{f["field"]: f["value"] for f in row if f["field"] != "@ptr"} for row in res["results"]]
        if time.monotonic() > limit:
            raise AssertionError(f"query {qid!r} still {res['status']!r} after {budget_s}s")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """count_distinct() is an aggregation: in a fields or filter command it is refused naming the
    command's span, while in stats it counts the distinct values of the seeded field.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-cdoutside-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_guarded(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="regions")

    regions = ["north", "south", "north", "east", "south", "north"]
    t0 = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName="regions",
        logEvents=[
            {"timestamp": t0 + i, "message": json.dumps({"zone": z, "n": i})} for i, z in enumerate(regions)
        ],
    )
    bounds = {"logGroupName": group, "startTime": t0 // 1000 - 600, "endTime": t0 // 1000 + 600}

    # The legal neighbour: the same call inside stats, re-run with backoff until every event counts.
    in_stats = "stats count_distinct(zone) as zones, count(*) as events"
    started, rows = [], []
    for attempt in range(10):
        qid = logs.start_query(queryString=in_stats, **bounds)["queryId"]
        assert isinstance(qid, str) and _ID_SHAPE.fullmatch(qid), f"StartQuery answered queryId {qid!r}, not a UUID"
        assert qid not in started, f"the queryId on attempt {attempt + 1} repeats an earlier one"
        started.append(qid)
        rows = _rows_when_done(logs, qid)
        if rows and rows[0].get("events") == str(len(regions)):
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))  # poll-interval: backs off while events land
    expected = [{"zones": str(len(set(regions))), "events": str(len(regions))}]
    assert rows == expected, f"{in_stats!r} gave {rows!r}, expected {expected!r}"

    lead = _LEAD_CHARS + len(group)
    refused = []
    for outside in ("fields count_distinct(zone) as zones", "filter count_distinct(zone) > 1"):
        code, message = _start_refused(logs, queryString=outside, **bounds)
        squeezed = outside.replace(" ", "")
        head = (
            f"No aggregation function expression allowed: {squeezed} "
            f"([{lead},{lead + len(outside) - 1}]) {_FRAME}"
        )
        assert code == "MalformedQueryException", f"{outside!r} drew {code!r}, expected MalformedQueryException"
        assert message.startswith(head) and message.endswith(_CLOSE), (
            f"{outside!r} was refused with {message!r}, expected {head!r}<request id>{_CLOSE!r}"
        )
        rid = message[len(head):-len(_CLOSE)]
        assert _ID_SHAPE.fullmatch(rid), f"{outside!r} refusal carries request id {rid!r}, not a UUID"
        refused.append(outside)

    # Neither refusal started a query: the history lists the accepted queries and none refused.
    seen, history = set(), []
    for _ in range(10):
        listing = logs.describe_queries(logGroupName=group).get("queries", [])
        seen = {q["queryId"] for q in listing}
        history = [q.get("queryString", "") for q in listing]
        if set(started) <= seen:
            break
        time.sleep(2.0)
    assert set(started) <= seen, f"{len(set(started) - seen)} accepted queries are not in DescribeQueries"
    leaked = [h for h in history if any(h.endswith(r) for r in refused)]
    assert leaked == [], f"refused queries appear in the history: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
