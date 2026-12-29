"""query-engine-configuration-ignores-spark-session-fields."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "query-engine-configuration-ignores-spark-session-fields"
GROUP = "engine-configuration"
SERVICES = ["athena"]

_TERMINAL = ("SUCCEEDED", "FAILED", "CANCELLED")
_QID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SQL = "SELECT x * 7 AS product FROM (VALUES 1, 2, 3) AS t(x) ORDER BY x"
_SESSION_ONLY = {
    "CoordinatorDpuSize": 1,
    "DefaultExecutorDpuSize": 1,
    "MaxConcurrentDpus": 4,
    "AdditionalConfigs": {"NotebookId": "unused-by-sql"},
    "SparkProperties": {"spark.sql.shuffle.partitions": "3"},
}
_CLASSIFIED = {
    "Classifications": [
        {"Name": "athena-query-engine-properties", "Properties": {"max-dpu-count": "8"}}
    ]
}


def _rows(ctx, athena, workgroup: str, **extra) -> list:
    """Run the query to SUCCEEDED and return its rows as lists of cell strings."""
    qid = athena.start_query_execution(QueryString=_SQL, WorkGroup=workgroup, **extra)[
        "QueryExecutionId"
    ]
    assert _QID.fullmatch(qid), f"StartQueryExecution returned QueryExecutionId {qid!r}"
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(180.0, left - 60.0))
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in _TERMINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"query stayed {status['State']!r} past its deadline")
        time.sleep(1)
    assert status["State"] == "SUCCEEDED", (
        f"the query with {sorted(extra.get('EngineConfiguration', {}))!r} ended {status!r}"
    )
    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    return [[cell.get("VarCharValue") for cell in row["Data"]] for row in rows]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartQueryExecution accepts the Spark session fields of EngineConfiguration and ignores
    them, as it does a Classifications entry: each variant returns the plain query's rows.
    """
    athena = ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-sqe-engcfg-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"ManagedQueryResultsConfiguration": {"Enabled": True}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        lambda w=workgroup: athena.delete_work_group(WorkGroup=w, RecursiveDeleteOption=True)
    )

    expected = [["product"], ["7"], ["14"], ["21"]]
    plain = _rows(ctx, athena, workgroup)
    assert plain == expected, f"the query without EngineConfiguration returned {plain!r}"

    session_fields = _rows(ctx, athena, workgroup, EngineConfiguration=_SESSION_ONLY)
    assert session_fields == expected, (
        f"the query carrying only Spark session fields returned {session_fields!r}"
    )

    classified = _rows(ctx, athena, workgroup, EngineConfiguration=_CLASSIFIED)
    assert classified == expected, (
        f"the query carrying an engine-properties classification returned {classified!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
