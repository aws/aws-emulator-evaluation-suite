"""batch-get-query-execution-reports-stopped-query-cancelled."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "batch-get-query-execution-reports-stopped-query-cancelled"
GROUP = "query-lifecycle"
SERVICES = ["athena"]

_FINAL = {"SUCCEEDED", "FAILED", "CANCELLED"}

# A cross join over generated rows that runs far longer than the stop takes to arrive.
_SLOW_SQL = (
    "SELECT sum((p.v * q.w) % 7) AS total "
    "FROM UNNEST(sequence(1, 20000)) AS p(v) "
    "CROSS JOIN UNNEST(sequence(1, 20000)) AS q(w) "
    "CROSS JOIN UNNEST(sequence(1, 20)) AS r(u)"
)


def _wait_s(ctx, cap_s):
    """cap_s, or less when the check has less time left, keeping 5 s for the failure message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _settle(athena, ctx, query_id, cap_s=120.0):
    """The query's Status once it leaves QUEUED/RUNNING; raises if it never does."""
    stop_at = time.monotonic() + _wait_s(ctx, cap_s)
    while True:
        status = athena.get_query_execution(QueryExecutionId=query_id)["QueryExecution"]["Status"]
        if status["State"] in _FINAL:
            return status
        if time.monotonic() >= stop_at:
            raise AssertionError(f"query still {status['State']!r} after {cap_s}s")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A query stopped before it finishes ends CANCELLED, and BatchGetQueryExecution
    reports that state beside a completed neighbour that still returns its row.
    """
    athena = ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-ath-cancel-")
    athena.create_work_group(
        Name=workgroup,
        Description="sim2real stopped-query state",
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
            "ManagedQueryResultsConfiguration": {"Enabled": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    control_id = athena.start_query_execution(
        QueryString="SELECT 6 * 7 AS answer", WorkGroup=workgroup
    )["QueryExecutionId"]
    control = _settle(athena, ctx, control_id)
    assert control["State"] == "SUCCEEDED", f"control query ended {control!r}, expected SUCCEEDED"
    rows = athena.get_query_results(QueryExecutionId=control_id)["ResultSet"]["Rows"]
    values = [[c.get("VarCharValue") for c in row["Data"]] for row in rows]
    assert values == [["answer"], ["42"]], f"control query rows were {values!r}"

    slow_id = athena.start_query_execution(QueryString=_SLOW_SQL, WorkGroup=workgroup)[
        "QueryExecutionId"
    ]
    athena.stop_query_execution(QueryExecutionId=slow_id)
    stopped = _settle(athena, ctx, slow_id)
    assert stopped["State"] == "CANCELLED", f"stopped query ended {stopped!r}, expected CANCELLED"

    batch = athena.batch_get_query_execution(QueryExecutionIds=[slow_id, control_id])
    assert batch["UnprocessedQueryExecutionIds"] == [], (
        f"both ids exist, yet some were unprocessed: {batch['UnprocessedQueryExecutionIds']!r}"
    )
    by_id = {q["QueryExecutionId"]: q for q in batch["QueryExecutions"]}
    assert set(by_id) == {slow_id, control_id}, f"batch returned ids {sorted(by_id)!r}"

    slow = by_id[slow_id]
    assert slow["Status"]["State"] == "CANCELLED", (
        f"batch reports the stopped query as {slow['Status']['State']!r}, expected CANCELLED"
    )
    assert slow["Query"] == _SLOW_SQL, f"batch returned query text {slow['Query']!r}"
    assert slow["WorkGroup"] == workgroup, f"stopped query workgroup was {slow['WorkGroup']!r}"
    assert by_id[control_id]["Status"]["State"] == "SUCCEEDED", (
        f"batch reports the control as {by_id[control_id]['Status']['State']!r}, expected SUCCEEDED"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
