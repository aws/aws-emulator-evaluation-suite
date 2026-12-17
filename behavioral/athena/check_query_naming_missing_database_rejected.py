"""query-naming-missing-database-rejected."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "query-naming-missing-database-rejected"
GROUP = "query-context"
SERVICES = ["athena"]

_SQL = "SELECT table_name FROM tables WHERE table_name = 'schemata'"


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
    """A query whose QueryExecutionContext names a database the catalog does not hold fails with
    SCHEMA_NOT_FOUND naming that database, while the same query in an existing database succeeds.
    """
    athena = ctx.client("athena")
    wg = ctx.unique_name("sim2real-athena-nodb-")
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
        QueryString=_SQL, WorkGroup=wg, QueryExecutionContext={"Database": "information_schema"}
    )["QueryExecutionId"]
    control = _settle(athena, ctx, control_id)
    assert control["Status"]["State"] == "SUCCEEDED", f"control query ended {control['Status']!r}"
    rows = athena.get_query_results(QueryExecutionId=control_id)["ResultSet"]["Rows"]
    got = [[d.get("VarCharValue") for d in r["Data"]] for r in rows[1:]]
    assert got == [["schemata"]], f"control query returned {got!r}"

    missing = ctx.unique_name("sim2real_nodb_").lower().replace("-", "_")
    bad_id = athena.start_query_execution(
        QueryString=_SQL, WorkGroup=wg, QueryExecutionContext={"Database": missing}
    )["QueryExecutionId"]
    bad = _settle(athena, ctx, bad_id)
    status = bad["Status"]
    assert status["State"] == "FAILED", f"query in a missing database ended {status!r}"
    err = status.get("AthenaError", {})
    got_err = (err.get("ErrorCategory"), err.get("ErrorType"))
    assert got_err == (2, 1301), f"missing-database error category and type were {got_err!r}"
    reason = status.get("StateChangeReason", "")
    assert reason.startswith("SCHEMA_NOT_FOUND"), f"missing-database reason was {reason!r}"
    assert f"'{missing}'" in reason, f"missing-database reason {reason!r} does not name {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
