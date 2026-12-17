"""query-without-database-runs-in-default-schema."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "query-without-database-runs-in-default-schema"
GROUP = "query-context"
SERVICES = ["athena"]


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


def _rows(athena, ctx, wg: str, sql: str, **context) -> list[list]:
    """Run ``sql`` and return its data rows as lists of text values."""
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=wg, **context)["QueryExecutionId"]
    qe = _settle(athena, ctx, qid)
    assert qe["Status"]["State"] == "SUCCEEDED", f"{sql!r} with {context!r} ended {qe['Status']!r}"
    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    return [[d.get("VarCharValue") for d in r["Data"]] for r in rows[1:]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A query started without a database in its QueryExecutionContext runs in the default schema,
    while a named database becomes the schema that unqualified table names resolve against.
    """
    athena = ctx.client("athena")
    wg = ctx.unique_name("sim2real-athena-db-")
    athena.create_work_group(
        Name=wg,
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
            "ManagedQueryResultsConfiguration": {"Enabled": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=wg: athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True))

    bare = _rows(athena, ctx, wg, "SELECT current_schema AS sch")
    assert bare == [["default"]], f"current_schema with no context was {bare!r}"

    catalog_only = _rows(athena, ctx, wg, "SELECT current_schema AS sch",
                         QueryExecutionContext={"Catalog": "AwsDataCatalog"})
    assert catalog_only == [["default"]], f"current_schema with only a catalog named was {catalog_only!r}"

    named = _rows(athena, ctx, wg, "SELECT current_schema AS sch",
                  QueryExecutionContext={"Database": "information_schema"})
    assert named == [["information_schema"]], f"current_schema with a database named was {named!r}"

    # An unqualified name resolves in the named database: information_schema holds a table "schemata".
    resolved = _rows(
        athena, ctx, wg,
        "SELECT schema_name FROM schemata WHERE schema_name = 'information_schema'",
        QueryExecutionContext={"Database": "information_schema"},
    )
    assert resolved == [["information_schema"]], f"unqualified schemata read returned {resolved!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
