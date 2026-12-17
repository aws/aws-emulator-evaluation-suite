"""duckdb-column-types-match-typeof-and-values-are-duckdb-text."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "duckdb-column-types-match-typeof-and-values-are-duckdb-text"
GROUP = "query-results"
SERVICES = ["athena"]

_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# name -> (SQL expression, DuckDB type name, the text DuckDB writes for the value)
_COLUMNS = {
    "whole": ("CAST(7 AS INTEGER)", "INTEGER", "7"),
    "wide": ("CAST(3000000000 AS BIGINT)", "BIGINT", "3000000000"),
    "money": ("CAST(2.5 AS DECIMAL(4,1))", "DECIMAL(4,1)", "2.5"),
    "day": ("DATE '2026-11-01'", "DATE", "2026-11-01"),
    "nums": ("[1, 2]", "INTEGER[]", "[1, 2]"),
    "pair": ("{'a': 1, 'b': 'x'}", "STRUCT(a INTEGER, b VARCHAR)", "{'a': 1, 'b': x}"),
    "lookup": ("MAP {'k': 1}", "MAP(VARCHAR, INTEGER)", "{k=1}"),
}


def _query() -> str:
    inner = ", ".join(f"{expr} AS {name}" for name, (expr, _, _) in _COLUMNS.items())
    outer = ", ".join(
        f"{name}, typeof({name}) AS {name}_type, CAST({name} AS VARCHAR) AS {name}_text"
        for name in _COLUMNS
    )
    return f"SELECT {outer} FROM (SELECT {inner}) AS t"


def _aggregate_query() -> str:
    return (
        "SELECT sum(v) AS total, typeof(sum(v)) AS total_type, "
        "count(*) AS rows_seen, typeof(count(*)) AS rows_seen_type "
        "FROM (VALUES (1), (2), (4)) AS t(v)"
    )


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


def _one_row(ctx, athena, workgroup: str, sql: str) -> tuple[dict, dict]:
    """The single data row as name -> Datum, and the column metadata as name -> ColumnInfo."""
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=workgroup)["QueryExecutionId"]
    assert isinstance(qid, str) and _QUERY_ID.fullmatch(qid), (
        f"QueryExecutionId {qid!r} is not a lowercase UUID"
    )
    execution = _finished(ctx, athena, qid)
    assert execution["Status"]["State"] == "SUCCEEDED", (
        f"{sql!r} ended {execution['Status']!r}, expected SUCCEEDED"
    )
    result = athena.get_query_results(QueryExecutionId=qid)
    rows = result["ResultSet"]["Rows"]
    info = result["ResultSet"]["ResultSetMetadata"]["ColumnInfo"]
    names = [c["Name"] for c in info]
    assert len(rows) == 2, f"expected a header and one data row, got {len(rows)} rows: {rows!r}"
    header = [d.get("VarCharValue") for d in rows[0]["Data"]]
    assert header == names, f"header row {header!r} differs from the column names {names!r}"
    return dict(zip(names, rows[1]["Data"])), {c["Name"]: c for c in info}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On a DuckDB workgroup, each ColumnInfo.Type is the DuckDB type name that typeof reports for
    that column, and each value is the text CAST AS VARCHAR gives in the same row; sum is a HUGEINT.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/duckdb-query-results-read.html
    Reference: https://docs.aws.amazon.com/athena/latest/ug/duckdb-data-types.html
    """
    athena = ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-duck-types-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"EngineVersion": {"SelectedEngineVersion": "DuckDB"},
                       "PublishCloudWatchMetricsEnabled": False},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    values, info = _one_row(ctx, athena, workgroup, _query())
    for name, (_, type_name, text) in _COLUMNS.items():
        reported = values[f"{name}_type"].get("VarCharValue")
        assert reported == type_name, f"typeof({name}) was {reported!r}, expected {type_name!r}"
        declared = info[name]["Type"]
        assert declared == reported, (
            f"column {name}: ColumnInfo.Type {declared!r} differs from typeof {reported!r}"
        )
        assert values[name] == {"VarCharValue": text}, (
            f"column {name} ({type_name}): expected the text {text!r}, got {values[name]!r}"
        )
        cast = values[f"{name}_text"]
        assert values[name] == cast, (
            f"column {name}: returned {values[name]!r}, but CAST AS VARCHAR in the same row gave {cast!r}"
        )
    assert (info["money"]["Precision"], info["money"]["Scale"]) == (4, 1), (
        f"DECIMAL(4,1) column reported precision/scale "
        f"{(info['money']['Precision'], info['money']['Scale'])!r}"
    )

    totals, total_info = _one_row(ctx, athena, workgroup, _aggregate_query())
    assert totals["total"] == {"VarCharValue": str(1 + 2 + 4)}, f"sum gave {totals['total']!r}"
    assert totals["rows_seen"] == {"VarCharValue": "3"}, f"count gave {totals['rows_seen']!r}"
    for name, type_name in (("total", "HUGEINT"), ("rows_seen", "BIGINT")):
        reported = totals[f"{name}_type"].get("VarCharValue")
        assert reported == type_name, f"typeof of {name} was {reported!r}, expected {type_name!r}"
        assert total_info[name]["Type"] == reported, (
            f"column {name}: ColumnInfo.Type {total_info[name]['Type']!r} differs from {reported!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
