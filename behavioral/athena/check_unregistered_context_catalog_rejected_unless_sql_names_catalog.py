"""unregistered-context-catalog-rejected-unless-sql-names-catalog."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "unregistered-context-catalog-rejected-unless-sql-names-catalog"
GROUP = "validation"
SERVICES = ["athena"]

_OVER = ("SUCCEEDED", "FAILED", "CANCELLED")
_EXEC_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _until_over(ctx, athena, qid: str) -> dict:
    """GetQueryExecution until the state is final, inside the check's remaining time."""
    left = ctx.time_left()
    cap = 200.0 if left is None else max(20.0, min(200.0, left - 60.0))
    limit = time.monotonic() + cap
    while True:
        qe = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if qe["Status"]["State"] in _OVER:
            return qe
        if time.monotonic() > limit:
            raise AssertionError(f"execution sat at {qe['Status']['State']!r} for {cap:.0f}s")
        time.sleep(1.0)


def _submit(ctx, athena, wg: str, sql: str, **context) -> dict:
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=wg, **context)["QueryExecutionId"]
    assert _EXEC_ID.fullmatch(qid), f"QueryExecutionId of {len(qid)} chars is not a UUID"
    return _until_over(ctx, athena, qid)


def _ok(ctx, athena, wg: str, sql: str, **context) -> dict:
    qe = _submit(ctx, athena, wg, sql, **context)
    assert qe["Status"]["State"] == "SUCCEEDED", f"{sql!r} {context!r} ended {qe['Status']!r}"
    return qe


def _column(athena, qid: str) -> list:
    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    return [r["Data"][0].get("VarCharValue") for r in rows]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A catalog spelled out in the SQL overrides a context Catalog that names no registered catalog;
    a name qualified only by database resolves in that catalog and the query fails CATALOG_NOT_FOUND.
    """
    athena = ctx.client("athena")
    wg = ctx.unique_name("sim2real-ath-ghcat-")
    athena.create_work_group(
        Name=wg,
        Description="sim2real unregistered context catalog",
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
            "ManagedQueryResultsConfiguration": {"Enabled": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda w=wg: athena.delete_work_group(WorkGroup=w, RecursiveDeleteOption=True))

    db = ctx.unique_name("sim2real_ghcat_").lower().replace("-", "_")
    absent_catalog = ctx.unique_name("sim2real_nocatalog_").lower().replace("-", "_")
    ctx.on_cleanup(lambda d=db: _ok(ctx, athena, wg, f"DROP DATABASE IF EXISTS {d} CASCADE"))
    _ok(ctx, athena, wg, f"CREATE DATABASE {db}")
    _ok(ctx, athena, wg, f"CREATE VIEW {db}.shown AS SELECT 'visible' AS what")

    listed = {c["CatalogName"] for page in athena.get_paginator("list_data_catalogs").paginate()
              for c in page["DataCatalogsSummary"]}
    assert absent_catalog not in listed, "the unregistered catalog name is listed as a data catalog"

    control = _ok(ctx, athena, wg, f"SELECT what FROM {db}.shown",
                  QueryExecutionContext={"Catalog": "AwsDataCatalog"})
    got = _column(athena, control["QueryExecutionId"])
    assert got == ["what", "visible"], f"read under the registered catalog returned {got!r}"

    full = _ok(ctx, athena, wg, f"SELECT what FROM awsdatacatalog.{db}.shown",
               QueryExecutionContext={"Catalog": absent_catalog})
    got = _column(athena, full["QueryExecutionId"])
    assert got == ["what", "visible"], (
        f"fully qualified read under an unregistered context catalog returned {got!r}"
    )

    partial = _submit(ctx, athena, wg, f"SELECT what FROM {db}.shown",
                      QueryExecutionContext={"Catalog": absent_catalog})
    status = partial["Status"]
    assert status["State"] == "FAILED", (
        f"database-qualified read under an unregistered context catalog ended {status['State']!r}"
    )
    err = status.get("AthenaError", {})
    kinds = (type(err.get("ErrorCategory")), type(err.get("ErrorType")), err.get("Retryable"))
    assert kinds == (int, int, False), (
        f"AthenaError (category type, error type, retryable) was {kinds!r}, "
        "expected integer codes and a non-retryable failure"
    )
    assert err.get("ErrorMessage", "").startswith("CATALOG_NOT_FOUND:"), (
        f"AthenaError message begins {err.get('ErrorMessage', '')[:20]!r}, not CATALOG_NOT_FOUND"
    )
    assert partial["QueryExecutionContext"].get("Catalog") == absent_catalog, (
        f"the failed execution recorded context {partial['QueryExecutionContext']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
