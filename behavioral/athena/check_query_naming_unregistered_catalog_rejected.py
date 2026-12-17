"""query-naming-unregistered-catalog-rejected."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "query-naming-unregistered-catalog-rejected"
GROUP = "query-context"
SERVICES = ["athena"]

_SQL = "SELECT schema_name FROM information_schema.schemata WHERE schema_name = 'information_schema'"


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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A query reading a table through a QueryExecutionContext catalog that is not registered fails
    with CATALOG_NOT_FOUND, and the same query naming AwsDataCatalog returns its row.
    """
    athena = ctx.client("athena")
    wg = ctx.unique_name("sim2real-athena-nocat-")
    athena.create_work_group(
        Name=wg,
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
            "ManagedQueryResultsConfiguration": {"Enabled": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=wg: athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True))

    control_id = athena.start_query_execution(
        QueryString=_SQL, WorkGroup=wg, QueryExecutionContext={"Catalog": "AwsDataCatalog"}
    )["QueryExecutionId"]
    control = _settle(athena, ctx, control_id)
    assert control["Status"]["State"] == "SUCCEEDED", f"control query ended {control['Status']!r}"
    rows = athena.get_query_results(QueryExecutionId=control_id)["ResultSet"]["Rows"]
    got = [[d.get("VarCharValue") for d in r["Data"]] for r in rows[1:]]
    assert got == [["information_schema"]], f"control query returned {got!r}"

    missing = ctx.unique_name("sim2real-nocat-")
    bad_id = athena.start_query_execution(
        QueryString=_SQL, WorkGroup=wg, QueryExecutionContext={"Catalog": missing}
    )["QueryExecutionId"]
    status = _settle(athena, ctx, bad_id)["Status"]
    assert status["State"] == "FAILED", f"query naming an unregistered catalog ended {status!r}"
    err = status.get("AthenaError", {})
    got_err = (err.get("ErrorCategory"), err.get("ErrorType"))
    assert got_err == (2, 1006), f"unregistered catalog error category and type were {got_err!r}"
    reason = status.get("StateChangeReason", "")
    assert reason.startswith("CATALOG_NOT_FOUND"), f"unregistered catalog reason was {reason!r}"
    assert f"'{missing.lower()}'" in reason, f"unregistered catalog reason {reason!r} does not name {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
