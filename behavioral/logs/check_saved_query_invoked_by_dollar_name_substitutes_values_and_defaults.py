"""saved-query-invoked-by-dollar-name-substitutes-values-and-defaults."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "saved-query-invoked-by-dollar-name-substitutes-values-and-defaults"
GROUP = "insights-saved-queries"
SERVICES = ["logs"]

_STREAM = "app"
# Each line carries a level, an application and a sequence number the queries select on.
_LINES = [
    {"level": "ERROR", "app": "orders", "seq": 1},
    {"level": "WARN", "app": "orders", "seq": 2},
    {"level": "WARN", "app": "billing", "seq": 3},
    {"level": "INFO", "app": "orders", "seq": 4},
    {"level": "ERROR", "app": "billing", "seq": 5},
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    budget = cap_s if left is None else max(30.0, min(cap_s, left - 60.0))
    return time.monotonic() + budget


def _seqs(logs, group: str, query: str, start_s: int, end_s: int, deadline: float) -> list[int]:
    """Run one Logs Insights query over ``group`` and return its ``seq`` column, sorted."""
    qid = logs.start_query(
        logGroupNames=[group], startTime=start_s, endTime=end_s, queryString=query
    )["queryId"]
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] == "Complete":
            out = []
            for row in res["results"]:
                cells = {c["field"]: c["value"] for c in row}
                assert "seq" in cells, f"query {query!r} returned a row without seq: {cells!r}"
                out.append(int(cells["seq"]))
            return sorted(out)
        assert res["status"] in ("Scheduled", "Running"), (
            f"query {query!r} ended {res['status']!r}"
        )
        assert time.monotonic() < deadline, f"query {query!r} still {res['status']!r}"
        time.sleep(1.5)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A saved Logs Insights query runs through StartQuery as $Name(...): values passed by name
    replace its {{placeholders}}, and a placeholder left out takes the parameter's default value.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_Insights-Saving-Queries.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-logssq-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=_STREAM)

    now_ms = int(time.time() * 1000)
    put = logs.put_log_events(
        logGroupName=group, logStreamName=_STREAM,
        logEvents=[{"timestamp": now_ms + i, "message": json.dumps(line)}
                   for i, line in enumerate(_LINES)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"PutLogEvents rejected events: {put!r}"
    start_s, end_s = now_ms // 1000 - 300, now_ms // 1000 + 300

    # A saved-query name is referenced bare after `$`, so it holds only letters, digits and _.
    qname = ctx.unique_name("sim2real_behav_sq_").replace("-", "_")
    template = "fields seq | filter level = {{logLevel}} and app = {{appName}} | sort seq asc"
    qdef = logs.put_query_definition(
        name=qname,
        queryString=template,
        queryLanguage="CWLI",
        parameters=[
            {"name": "logLevel", "defaultValue": '"ERROR"', "description": "level to keep"},
            {"name": "appName", "defaultValue": '"billing"', "description": "application"},
        ],
    )
    qdef_id = qdef["queryDefinitionId"]
    ctx.on_cleanup(_teardown(lambda: logs.delete_query_definition(queryDefinitionId=qdef_id),
                             "ResourceNotFoundException"))

    deadline = _deadline(ctx, 240.0)
    # Ingestion into Logs Insights is asynchronous: wait until every written line is queryable.
    want_all = [line["seq"] for line in _LINES]
    while True:
        seen = _seqs(logs, group, "fields seq | sort seq asc", start_s, end_s, deadline)
        if seen == want_all:
            break
        assert time.monotonic() < deadline, f"only seq {seen!r} of {want_all!r} became queryable"
        time.sleep(2)

    inline = _seqs(logs, group,
                   'fields seq | filter level = "WARN" and app = "orders" | sort seq asc',
                   start_s, end_s, deadline)
    assert inline == [2], f"the inline WARN/orders query returned seq {inline!r}, expected [2]"

    both = _seqs(logs, group, f'${qname}(logLevel = "WARN", appName = "orders")',
                 start_s, end_s, deadline)
    assert both == inline, (
        f"the saved query run with both values returned seq {both!r}, expected {inline!r}"
    )

    defaults = _seqs(logs, group, f"${qname}()", start_s, end_s, deadline)
    assert defaults == [5], (
        f"the saved query run with no values returned seq {defaults!r}; its defaults "
        "ERROR/billing select only [5]"
    )

    one = _seqs(logs, group, f'${qname}(logLevel = "WARN")', start_s, end_s, deadline)
    assert one == [3], (
        f"the saved query run with only logLevel=WARN returned seq {one!r}; the appName default "
        "billing makes that [3]"
    )

    stored = [
        d for d in logs.describe_query_definitions(queryDefinitionNamePrefix=qname)[
            "queryDefinitions"]
        if d["queryDefinitionId"] == qdef_id
    ]
    assert len(stored) == 1 and stored[0]["queryString"] == template, (
        f"the saved definition no longer holds its template after the runs: {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
