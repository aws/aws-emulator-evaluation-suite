"""duckdb-select-data-manifest-read-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "duckdb-select-data-manifest-read-rejected"
GROUP = "query-results"
SERVICES = ["athena"]

_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

_SQL = "SELECT v, v * v AS square FROM (VALUES (3), (4)) AS t(v) ORDER BY v"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _finished(ctx, athena, qid: str) -> dict:
    """GetQueryExecution polled until the query leaves QUEUED and RUNNING."""
    left = ctx.time_left()
    budget = 180.0 if left is None else max(5.0, min(180.0, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        execution = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if execution["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return execution
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {execution['Status']['State']!r} after {budget:.0f}s")
        time.sleep(2)


def _values(result: dict) -> list[list[str | None]]:
    return [[d.get("VarCharValue") for d in row["Data"]] for row in result["ResultSet"]["Rows"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A DuckDB SELECT writes no manifest: GetQueryResults with DATA_MANIFEST is refused, while the
    same execution read as DATA_ROWS, before and after the refusal, returns its rows.

    Reference: https://docs.aws.amazon.com/athena/latest/APIReference/API_GetQueryResults.html
    """
    athena = ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-duck-manifest-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"EngineVersion": {"SelectedEngineVersion": "DuckDB"},
                       "PublishCloudWatchMetricsEnabled": False},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    qid = athena.start_query_execution(QueryString=_SQL, WorkGroup=workgroup)["QueryExecutionId"]
    assert isinstance(qid, str) and _QUERY_ID.fullmatch(qid), (
        f"QueryExecutionId {qid!r} is not a lowercase UUID"
    )
    execution = _finished(ctx, athena, qid)
    assert execution["Status"]["State"] == "SUCCEEDED", (
        f"the query ended {execution['Status']!r}, expected SUCCEEDED"
    )
    want = [["v", "square"], ["3", str(3 * 3)], ["4", str(4 * 4)]]
    before = _values(athena.get_query_results(QueryExecutionId=qid, QueryResultType="DATA_ROWS"))
    assert before == want, f"the DATA_ROWS read returned {before!r}, expected {want!r}"

    got = _refusal(lambda: athena.get_query_results(QueryExecutionId=qid,
                                                    QueryResultType="DATA_MANIFEST"))
    expected = (
        "InvalidRequestException",
        "Manifest files are only available for INSERT, CTAS (CREATE TABLE AS SELECT), and UNLOAD "
        f"queries. query {qid} does not generate a manifest file.",
    )
    assert got == expected, f"a DATA_MANIFEST read of a SELECT: expected {expected!r}, got {got!r}"

    after = _values(athena.get_query_results(QueryExecutionId=qid))
    assert after == want, f"after the refusal the default read returned {after!r}, expected {want!r}"
    state = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]["State"]
    assert state == "SUCCEEDED", f"the execution is {state!r} after the refused read"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
