"""query-catalog-named-in-sql-or-execution-context-reads-same-view."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "query-catalog-named-in-sql-or-execution-context-reads-same-view"
GROUP = "data-plane"
SERVICES = ["athena"]

_FINAL = ("SUCCEEDED", "FAILED", "CANCELLED")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _settle(ctx, athena, qid: str) -> dict:
    """Poll one execution to a final state, capped by the remaining check time."""
    left = ctx.time_left()
    cap = 240.0 if left is None else max(20.0, min(240.0, left - 60.0))
    stop = time.monotonic() + cap
    while True:
        qe = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if qe["Status"]["State"] in _FINAL:
            return qe
        if time.monotonic() > stop:
            raise AssertionError(f"execution still {qe['Status']['State']!r} after {cap:.0f}s")
        time.sleep(1.0)


def _query(ctx, athena, wg: str, sql: str, **context) -> dict:
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=wg, **context)["QueryExecutionId"]
    assert _UUID.fullmatch(qid), f"QueryExecutionId of {len(qid)} chars is not a UUID"
    qe = _settle(ctx, athena, qid)
    assert qe["Status"]["State"] == "SUCCEEDED", f"{sql!r} {context!r} ended {qe['Status']!r}"
    return qe


def _cells(athena, qid: str) -> list:
    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    return [[c.get("VarCharValue") for c in r["Data"]] for r in rows]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A view is reached the same way whether its catalog is written in the SQL as
    catalog.database.view or passed as QueryExecutionContext.Catalog with a shorter name.
    """
    athena = ctx.client("athena")
    wg = ctx.unique_name("sim2real-ath-catq-")
    athena.create_work_group(
        Name=wg,
        Description="sim2real catalog resolution",
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
            "ManagedQueryResultsConfiguration": {"Enabled": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda w=wg: athena.delete_work_group(WorkGroup=w, RecursiveDeleteOption=True))

    db = ctx.unique_name("sim2real_catq_").lower().replace("-", "_")
    token = ctx.unique_name("tok").lower().replace("-", "")
    ctx.on_cleanup(lambda d=db: _query(ctx, athena, wg, f"DROP DATABASE IF EXISTS {d} CASCADE"))
    _query(ctx, athena, wg, f"CREATE DATABASE {db}")
    _query(ctx, athena, wg, f"CREATE VIEW {db}.probe AS SELECT '{token}' AS mark")
    want = [["mark"], [token]]

    inline = _query(ctx, athena, wg, f"SELECT mark FROM awsdatacatalog.{db}.probe")
    got = _cells(athena, inline["QueryExecutionId"])
    assert got == want, f"catalog named in the SQL returned {got!r}, expected {want!r}"

    by_param = _query(ctx, athena, wg, f"SELECT mark FROM {db}.probe",
                      QueryExecutionContext={"Catalog": "AwsDataCatalog"})
    got = _cells(athena, by_param["QueryExecutionId"])
    assert got == want, f"catalog passed as Catalog returned {got!r}, expected {want!r}"

    both = _query(ctx, athena, wg, "SELECT mark FROM probe",
                  QueryExecutionContext={"Catalog": "AwsDataCatalog", "Database": db})
    got = _cells(athena, both["QueryExecutionId"])
    assert got == want, f"catalog and database from the context returned {got!r}, expected {want!r}"

    ddl = _query(ctx, athena, wg, f"SHOW TABLES IN {db}",
                 QueryExecutionContext={"Catalog": "AwsDataCatalog"})
    listed = [r[0] for r in _cells(athena, ddl["QueryExecutionId"])]
    assert "probe" in listed, f"SHOW TABLES under the Catalog parameter listed {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
