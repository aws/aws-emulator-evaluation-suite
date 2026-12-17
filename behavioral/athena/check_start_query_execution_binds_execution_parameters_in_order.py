"""start-query-execution-binds-execution-parameters-in-order."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-query-execution-binds-execution-parameters-in-order"
GROUP = "data-plane"
SERVICES = ["athena"]

_SQL = "SELECT ? AS label, ? * 3 AS tripled"
_TERMINAL = ("SUCCEEDED", "FAILED", "CANCELLED")
_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _drop_workgroup(athena, name: str) -> None:
    """Delete the workgroup and its history; an already-absent workgroup is the only tolerated error."""
    try:
        athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "InvalidRequestException" and err.get("Message") == "WorkGroup is not found.":
            return
        raise


def _finish(ctx, athena, query_id: str) -> dict:
    """Poll GetQueryExecution until the query reaches a terminal state, bounded by the check's time."""
    budget = min(240.0, (ctx.time_left() or 300.0) - 30.0)
    deadline = time.monotonic() + budget
    while True:
        status = athena.get_query_execution(QueryExecutionId=query_id)["QueryExecution"]["Status"]
        if status["State"] in _TERMINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {status['State']!r} after {budget:.0f}s")
        time.sleep(1)


def _rows(athena, query_id: str) -> list:
    result = athena.get_query_results(QueryExecutionId=query_id)["ResultSet"]["Rows"]
    return [[cell.get("VarCharValue") for cell in row["Data"]] for row in result]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """ExecutionParameters fill the `?` placeholders of a plain query in the order they occur, as
    typed values the engine computes with, so swapping the list swaps what each column returns.
    """
    athena = ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-ath-params-")
    athena.create_work_group(
        Name=workgroup,
        Description="sim2real positional query parameters",
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
            "ManagedQueryResultsConfiguration": {"Enabled": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda wg=workgroup: _drop_workgroup(athena, wg))

    outcomes = {}
    for label, number in (("alpha", 14), ("omega", 5)):
        query_id = athena.start_query_execution(
            QueryString=_SQL,
            WorkGroup=workgroup,
            ExecutionParameters=[f"'{label}'", str(number)],
        )["QueryExecutionId"]
        assert _QUERY_ID.fullmatch(query_id), (
            f"StartQueryExecution returned a {len(query_id)}-character QueryExecutionId, not a UUID"
        )
        status = _finish(ctx, athena, query_id)
        assert status["State"] == "SUCCEEDED", (
            f"parameterized query with ({label!r}, {number}) ended {status!r}, expected SUCCEEDED"
        )
        outcomes[label] = (query_id, _rows(athena, query_id))

    assert outcomes["alpha"][0] != outcomes["omega"][0], (
        "the two parameterized submissions were given the same QueryExecutionId"
    )
    for label, number in (("alpha", 14), ("omega", 5)):
        query_id, rows = outcomes[label]
        expected = [["label", "tripled"], [label, str(number * 3)]]
        assert rows == expected, (
            f"query bound with ({label!r}, {number}) returned {rows!r}, expected {expected!r}"
        )
        stored = athena.get_query_execution(QueryExecutionId=query_id)["QueryExecution"]
        assert stored["Query"] == _SQL, (
            f"the stored query text is {stored['Query']!r}, expected the placeholder text {_SQL!r}"
        )
        assert stored["WorkGroup"] == workgroup, (
            f"the query ran in workgroup {stored['WorkGroup']!r}, expected the check's own workgroup"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
