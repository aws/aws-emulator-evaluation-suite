"""duckdb-varchar-with-commas-quotes-and-newline-returned-unquoted."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "duckdb-varchar-with-commas-quotes-and-newline-returned-unquoted"
GROUP = "query-results"
SERVICES = ["athena"]

_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# Keyed so the result order is fixed by ORDER BY; None stands for a SQL NULL.
_TEXTS = {
    1: 'a,"b"',
    2: 'say "hi", then leave',
    3: "",
    4: None,
    5: "first line\nsecond, line",
}


def _sql_literal(text: str | None) -> str:
    if text is None:
        return "CAST(NULL AS VARCHAR)"
    parts = text.split("\n")
    quoted = ["'" + p.replace("'", "''") + "'" for p in parts]
    return " || chr(10) || ".join(quoted)


def _query() -> str:
    rows = ", ".join(f"({k}, {_sql_literal(v)})" for k, v in _TEXTS.items())
    return (
        "SELECT k, s, length(s) AS n, strpos(s, ',') AS comma_at "
        f"FROM (VALUES {rows}) AS t(k, s) ORDER BY k"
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


def _all_rows(athena, qid: str) -> tuple[list, list]:
    """Every row of every page, and the column metadata of the first page."""
    rows, columns, token = [], None, None
    while True:
        page = athena.get_query_results(QueryExecutionId=qid, **({"NextToken": token} if token else {}))
        if columns is None:
            columns = page["ResultSet"]["ResultSetMetadata"]["ColumnInfo"]
        rows += page["ResultSet"]["Rows"]
        token = page.get("NextToken")
        if not token:
            return rows, columns


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On a DuckDB workgroup, GetQueryResults returns VARCHAR values holding commas, quotes and
    newlines as their bare text, without CSV quoting, keeps '' apart from NULL, and each text has
    the length the engine computed for it.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/duckdb-query-results-read.html
    """
    athena = ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-duck-text-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"EngineVersion": {"SelectedEngineVersion": "DuckDB"},
                       "PublishCloudWatchMetricsEnabled": False},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    qid = athena.start_query_execution(QueryString=_query(), WorkGroup=workgroup)["QueryExecutionId"]
    assert isinstance(qid, str) and _QUERY_ID.fullmatch(qid), (
        f"QueryExecutionId {qid!r} is not a lowercase UUID"
    )
    execution = _finished(ctx, athena, qid)
    assert execution["Status"]["State"] == "SUCCEEDED", (
        f"the query ended {execution['Status']!r}, expected SUCCEEDED"
    )

    rows, columns = _all_rows(athena, qid)
    types = [(c["Name"], c["Type"]) for c in columns]
    assert types == [("k", "INTEGER"), ("s", "VARCHAR"), ("n", "BIGINT"), ("comma_at", "BIGINT")], (
        f"column names and types were {types!r}"
    )
    header = [d.get("VarCharValue") for d in rows[0]["Data"]]
    assert header == ["k", "s", "n", "comma_at"], f"the first row was {header!r}, not the header"

    data = rows[1:]
    got = {int(r["Data"][0]["VarCharValue"]): r["Data"][1:] for r in data}
    assert sorted(got) == sorted(_TEXTS), f"rows came back for keys {sorted(got)!r}"
    for key, text in _TEXTS.items():
        value, length, comma = got[key]
        if text is None:
            assert (value, length, comma) == ({}, {}, {}), (
                f"a NULL text came back as {(value, length, comma)!r}, expected three empty Datums"
            )
            continue
        assert value == {"VarCharValue": text}, (
            f"row {key}: expected the bare text {text!r}, got {value!r}"
        )
        # The engine's own length and comma position agree with the text that came back.
        returned = value["VarCharValue"]
        assert length == {"VarCharValue": str(len(returned))}, (
            f"row {key}: length column {length!r}, but the returned text has {len(returned)} chars"
        )
        assert comma == {"VarCharValue": str(returned.find(",") + 1)}, (
            f"row {key}: strpos column {comma!r} disagrees with the returned text {returned!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
