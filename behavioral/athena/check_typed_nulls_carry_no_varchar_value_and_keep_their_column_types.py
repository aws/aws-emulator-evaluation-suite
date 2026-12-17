"""typed-nulls-carry-no-varchar-value-and-keep-their-column-types."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "typed-nulls-carry-no-varchar-value-and-keep-their-column-types"
GROUP = "result-representation"
SERVICES = ["athena"]

# One NULL row and one valued row per type; the empty string column tells NULL apart from ''.
_QUERY = (
    "SELECT * FROM (VALUES "
    "(0, CAST(NULL AS integer), CAST(NULL AS varchar), CAST(NULL AS boolean), "
    "CAST(NULL AS date), CAST(NULL AS double), CAST(NULL AS decimal(4,1)), "
    "CAST(NULL AS array(integer)), ''), "
    "(1, 7, 'seven', true, DATE '2024-02-29', 2.5, DECIMAL '12.5', ARRAY[3, 4], 'x')"
    ") AS t(k, i, s, b, d, f, m, a, e) ORDER BY k"
)
_NAMES = ["k", "i", "s", "b", "d", "f", "m", "a", "e"]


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
    """A NULL of any column type comes back from GetQueryResults as a Datum with no VarCharValue,
    distinct from an empty string, while ColumnInfo keeps each column's declared type.

    Reference: https://docs.aws.amazon.com/athena/latest/APIReference/API_Datum.html
    Reference: https://docs.aws.amazon.com/athena/latest/APIReference/API_GetQueryResults.html
    """
    athena = ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-typed-nulls-")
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
    assert "NextToken" not in result, "a three-row result was split across pages"
    columns = result["ResultSet"]["ResultSetMetadata"]["ColumnInfo"]
    rows = [row["Data"] for row in result["ResultSet"]["Rows"]]

    assert [c["Name"] for c in columns] == _NAMES, f"column names were {columns!r}"
    types = [c["Type"] for c in columns]
    assert types == [
        "integer", "integer", "varchar", "boolean", "date", "double", "decimal", "array",
        "varchar",
    ], f"column types were {types!r}"
    decimal = columns[_NAMES.index("m")]
    assert (decimal["Precision"], decimal["Scale"]) == (4, 1), (
        f"the decimal(4,1) column reported {decimal!r}"
    )

    assert len(rows) == 3, f"expected a header and two rows, got {rows!r}"
    assert rows[0] == [{"VarCharValue": n} for n in _NAMES], f"the header row was {rows[0]!r}"
    nulls = rows[1]
    assert nulls[0] == {"VarCharValue": "0"}, f"the NULL row's key was {nulls[0]!r}"
    assert nulls[1:8] == [{}] * 7, f"typed NULLs came back as {nulls[1:8]!r}, not empty Datums"
    assert nulls[8] == {"VarCharValue": ""}, f"the empty string came back as {nulls[8]!r}"

    valued = [d.get("VarCharValue") for d in rows[2]]
    assert valued == ["1", "7", "seven", "true", "2024-02-29", "2.5", "12.5", "[3, 4]", "x"], (
        f"the valued row read {valued!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
