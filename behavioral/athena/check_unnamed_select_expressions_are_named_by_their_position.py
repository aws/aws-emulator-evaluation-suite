"""unnamed-select-expressions-are-named-by-their-position."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "unnamed-select-expressions-are-named-by-their-position"
GROUP = "result-representation"
SERVICES = ["athena"]

_QUERY = "SELECT 1 + 1, 'k' AS label, 2 * 3, upper('a')"


def _run_query(athena, workgroup: str, budget_s: float) -> str:
    qid = athena.start_query_execution(QueryString=_QUERY, WorkGroup=workgroup)[
        "QueryExecutionId"
    ]
    deadline = time.monotonic() + budget_s
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            assert status["State"] == "SUCCEEDED", f"the query ended {status!r}"
            return qid
        if time.monotonic() > deadline:
            raise AssertionError(f"the query was still {status['State']!r} after {budget_s}s")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On Athena engine version 3 an unaliased SELECT expression is named _col<position>, counting
    aliased columns too, in both ColumnInfo and the header row, while an alias keeps its name.

    Reference: https://docs.aws.amazon.com/athena/latest/APIReference/API_ColumnInfo.html
    """
    athena = ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-col-names-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={
            "ManagedQueryResultsConfiguration": {"Enabled": True},
            "EnforceWorkGroupConfiguration": True,
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)
    )

    qid = _run_query(athena, workgroup, max(60.0, min(240.0, (ctx.time_left() or 900.0) / 3)))
    result = athena.get_query_results(QueryExecutionId=qid)
    columns = result["ResultSet"]["ResultSetMetadata"]["ColumnInfo"]
    rows = [[d.get("VarCharValue") for d in row["Data"]] for row in result["ResultSet"]["Rows"]]

    expected = ["_col0", "label", "_col2", "_col3"]
    assert [c["Name"] for c in columns] == expected, f"column names were {columns!r}"
    assert [c["Label"] for c in columns] == expected, f"column labels were {columns!r}"
    assert [c["Type"] for c in columns] == ["integer", "varchar", "integer", "varchar"], (
        f"column types were {columns!r}"
    )
    assert rows == [expected, ["2", "k", "6", "A"]], f"the result rows were {rows!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
