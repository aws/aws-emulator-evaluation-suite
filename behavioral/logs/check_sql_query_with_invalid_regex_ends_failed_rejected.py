"""sql-query-with-invalid-regex-ends-failed-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sql-query-with-invalid-regex-ends-failed-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(logs, query_id: str, budget_s: float = 120.0) -> dict:
    """GetQueryResults once the query leaves Scheduled/Running; raise if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        resp = logs.get_query_results(queryId=query_id)
        if resp["status"] not in ("Scheduled", "Running"):
            return resp
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {resp['status']!r} after {budget_s}s")
        time.sleep(1)


def _listed(logs, group: str, status: str) -> dict[str, dict]:
    """DescribeQueries for the group filtered to ``status``, every page, keyed by query id."""
    out: dict[str, dict] = {}
    kwargs = {"logGroupName": group, "status": status}
    while True:
        page = logs.describe_queries(**kwargs)
        out.update({q["queryId"]: q for q in page["queries"]})
        if not page.get("nextToken"):
            return out
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A SQL query whose regexp_like pattern is not a valid regex is accepted by StartQuery but
    ends Failed with no rows, and DescribeQueries lists it under Failed; the same query with a
    valid pattern completes with the matching event.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-sqlfail-")
    stream = "web"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    now_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[
            {"timestamp": now_ms - 4_000, "message": "alpha login ok"},
            {"timestamp": now_ms - 3_000, "message": "beta login failed"},
        ],
    )
    window = {"startTime": now_ms // 1000 - 600, "endTime": now_ms // 1000 + 600}

    def sql(pattern: str) -> str:
        return f"SELECT `@message` FROM `{group}` WHERE regexp_like(`@message`, '{pattern}')"

    # The Insights index fills asynchronously; re-run the control until it sees its event.
    deadline = time.monotonic() + 240
    while True:
        good_id = logs.start_query(queryLanguage="SQL", queryString=sql("^alpha"), **window)["queryId"]
        assert _UUID.fullmatch(good_id), f"StartQuery returned a {len(good_id)}-char query id, not a UUID"
        good = _settle(logs, good_id)
        assert good["status"] == "Complete", f"the valid-pattern query ended {good['status']!r}"
        if good["results"]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the valid-pattern query matched nothing in 240s: {good['statistics']!r}")
        time.sleep(2)
    rows = [{f["field"]: f["value"] for f in r if f["field"] == "@message"} for r in good["results"]]
    assert rows == [{"@message": "alpha login ok"}], f"valid-pattern rows were {rows!r}"

    bad_id = logs.start_query(queryLanguage="SQL", queryString=sql("("), **window)["queryId"]
    assert _UUID.fullmatch(bad_id), f"StartQuery returned a {len(bad_id)}-char query id, not a UUID"
    assert bad_id != good_id, "StartQuery returned the control query's id for a second query"
    bad = _settle(logs, bad_id)
    assert bad["status"] == "Failed", f"an unbalanced-parenthesis pattern ended {bad['status']!r}, expected Failed"
    assert bad["results"] == [], f"a failed query returned rows: {bad['results']!r}"

    failed = _listed(logs, group, "Failed")
    assert bad_id in failed, f"DescribeQueries(status=Failed) for the group lists {sorted(failed)!r}"
    entry = failed[bad_id]
    assert (entry["status"], entry["queryLanguage"]) == ("Failed", "SQL"), f"Failed entry was {entry!r}"
    assert good_id not in failed, "the completed control query is listed under Failed"

    complete = _listed(logs, group, "Complete")
    assert good_id in complete and bad_id not in complete, (
        f"DescribeQueries(status=Complete) must hold the control and not the failed query: {sorted(complete)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
