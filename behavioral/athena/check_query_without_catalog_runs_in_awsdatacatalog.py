"""query-without-catalog-runs-in-awsdatacatalog."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "query-without-catalog-runs-in-awsdatacatalog"
GROUP = "query-context"
SERVICES = ["athena"]

_SQL = "SELECT current_catalog AS cat"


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


def _single_value(athena, ctx, wg: str, **context) -> tuple[str, dict]:
    """Run the catalog probe and return its one value and the execution record."""
    qid = athena.start_query_execution(QueryString=_SQL, WorkGroup=wg, **context)["QueryExecutionId"]
    qe = _settle(athena, ctx, qid)
    assert qe["Status"]["State"] == "SUCCEEDED", f"probe with {context!r} ended {qe['Status']!r}"
    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    assert len(rows) == 2, f"probe with {context!r} returned rows {rows!r}"
    return rows[1]["Data"][0].get("VarCharValue"), qe


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A query started without a catalog in its QueryExecutionContext runs in AwsDataCatalog, the
    same catalog a query naming AwsDataCatalog explicitly runs in.
    """
    athena = ctx.client("athena")
    wg = ctx.unique_name("sim2real-athena-cat-")
    athena.create_work_group(
        Name=wg,
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
            "ManagedQueryResultsConfiguration": {"Enabled": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=wg: athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True))

    bare, bare_qe = _single_value(athena, ctx, wg)
    assert bare == "awsdatacatalog", f"current_catalog with no context was {bare!r}"

    db_only, _ = _single_value(athena, ctx, wg, QueryExecutionContext={"Database": "information_schema"})
    assert db_only == "awsdatacatalog", f"current_catalog with only a database named was {db_only!r}"

    named, named_qe = _single_value(athena, ctx, wg, QueryExecutionContext={"Catalog": "AwsDataCatalog"})
    assert named == bare, f"naming AwsDataCatalog gave {named!r}, the bare query gave {bare!r}"

    assert bare_qe["QueryExecutionContext"] == {}, (
        f"the bare query's recorded context was {bare_qe['QueryExecutionContext']!r}"
    )
    # The recorded context carries the catalog name in its lowercase form.
    assert named_qe["QueryExecutionContext"] == {"Catalog": "awsdatacatalog"}, (
        f"the named query's recorded context was {named_qe['QueryExecutionContext']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
