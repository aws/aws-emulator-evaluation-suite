"""query-results-render-values-as-text-and-null-as-absent-value."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "query-results-render-values-as-text-and-null-as-absent-value"
GROUP = "query-results"
SERVICES = ["athena"]

_SQL = (
    "SELECT 42 AS whole, 'kiwi' AS word, '' AS blank, true AS flag, "
    "CAST(NULL AS integer) AS missing_int, CAST(NULL AS varchar) AS missing_text, "
    "DATE '2026-03-14' AS day, CAST(7.25 AS decimal(6,2)) AS price"
)
_NAMES = ["whole", "word", "blank", "flag", "missing_int", "missing_text", "day", "price"]


def _settle(athena, ctx, qid: str) -> dict:
    """Poll one query until it reaches a terminal state."""
    deadline = time.monotonic() + max(30.0, min(300.0, (ctx.time_left() or 900.0) - 60.0))
    while True:
        qe = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if qe["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return qe
        if time.monotonic() > deadline:
            raise AssertionError(f"query stayed {qe['Status']['State']!r} past its deadline")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetQueryResults returns every non-NULL value as text in VarCharValue, an empty string as an
    empty VarCharValue, and a NULL of any type as a Datum without VarCharValue.
    """
    athena = ctx.client("athena")
    wg = ctx.unique_name("sim2real-athena-text-")
    athena.create_work_group(
        Name=wg,
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
            "ManagedQueryResultsConfiguration": {"Enabled": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=wg: athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True))

    qid = athena.start_query_execution(QueryString=_SQL, WorkGroup=wg)["QueryExecutionId"]
    qe = _settle(athena, ctx, qid)
    assert qe["Status"]["State"] == "SUCCEEDED", f"literal SELECT ended {qe['Status']!r}"

    result = athena.get_query_results(QueryExecutionId=qid)
    assert "NextToken" not in result, f"a one-row result carried a NextToken: {result.get('NextToken')!r}"
    columns = result["ResultSet"]["ResultSetMetadata"]["ColumnInfo"]
    assert [c["Name"] for c in columns] == _NAMES, f"column names were {[c['Name'] for c in columns]!r}"
    types = [c["Type"] for c in columns]
    assert types == ["integer", "varchar", "varchar", "boolean", "integer", "varchar", "date", "decimal"], (
        f"column types were {types!r}"
    )

    rows = result["ResultSet"]["Rows"]
    assert len(rows) == 2, f"expected a header row and one data row, got {rows!r}"
    header = [d.get("VarCharValue") for d in rows[0]["Data"]]
    assert header == _NAMES, f"the header row was {header!r}"

    data = rows[1]["Data"]
    assert len(data) == len(_NAMES), f"the data row had {len(data)} entries: {data!r}"
    values = dict(zip(_NAMES, data))
    expected_text = {"whole": "42", "word": "kiwi", "blank": "", "flag": "true", "day": "2026-03-14", "price": "7.25"}
    for name, text in expected_text.items():
        assert values[name] == {"VarCharValue": text}, f"{name} came back as {values[name]!r}, expected {text!r}"
    for name in ("missing_int", "missing_text"):
        assert values[name] == {}, f"NULL column {name} came back as {values[name]!r}, expected an empty Datum"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
