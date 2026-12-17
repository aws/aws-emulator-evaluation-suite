"""execution-parameter-over-1024-characters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execution-parameter-over-1024-characters-rejected"
GROUP = "overly-permissive"
SERVICES = ["athena"]

_LIMIT = 1024
_SQL = "SELECT length(?) AS chars"
_TERMINAL = ("SUCCEEDED", "FAILED", "CANCELLED")
_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_REFUSAL = (
    "1 validation error detected: Value at 'executionParameters' failed to satisfy constraint: "
    "Member must satisfy constraint: [Member must have length less than or equal to 1024, "
    "Member must have length greater than or equal to 1]"
)


def _drop_workgroup(athena, name: str) -> None:
    """Delete the workgroup recursively; tolerate only the workgroup's own not-found refusal."""
    try:
        athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "InvalidRequestException" and err.get("Message") == "WorkGroup is not found.":
            return
        raise


def _await_terminal(ctx, athena, query_id: str) -> dict:
    budget = min(240.0, (ctx.time_left() or 300.0) - 30.0)
    deadline = time.monotonic() + budget
    while True:
        status = athena.get_query_execution(QueryExecutionId=query_id)["QueryExecution"]["Status"]
        if status["State"] in _TERMINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"query left {status['State']!r} after {budget:.0f}s")
        time.sleep(1)


def _refused(fn) -> tuple:
    """(code, message) of the refusal ``fn`` meets; raises when the call goes through."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _quoted(total_chars: int) -> str:
    """A SQL string literal of exactly ``total_chars`` characters, quotes included."""
    return "'" + "k" * (total_chars - 2) + "'"


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """One ExecutionParameter of exactly 1024 characters is bound whole into the query, and one of
    1025 characters is refused at submission without starting an execution.
    """
    athena = ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-ath-paramlen-")
    athena.create_work_group(
        Name=workgroup,
        Description="sim2real execution parameter length",
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
            "ManagedQueryResultsConfiguration": {"Enabled": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda wg=workgroup: _drop_workgroup(athena, wg))

    at_limit = _quoted(_LIMIT)
    query_id = athena.start_query_execution(
        QueryString=_SQL, WorkGroup=workgroup, ExecutionParameters=[at_limit]
    )["QueryExecutionId"]
    assert _QUERY_ID.fullmatch(query_id), (
        f"StartQueryExecution returned a {len(query_id)}-character QueryExecutionId, not a UUID"
    )
    status = _await_terminal(ctx, athena, query_id)
    assert status["State"] == "SUCCEEDED", f"a {_LIMIT}-character parameter ended {status!r}"
    rows = athena.get_query_results(QueryExecutionId=query_id)["ResultSet"]["Rows"]
    values = [[cell.get("VarCharValue") for cell in row["Data"]] for row in rows]
    assert values == [["chars"], [str(_LIMIT - 2)]], (
        f"length of the bound {_LIMIT}-character literal came back {values!r}, "
        f"expected {_LIMIT - 2} characters between the quotes"
    )

    got = _refused(
        lambda: athena.start_query_execution(
            QueryString=_SQL, WorkGroup=workgroup, ExecutionParameters=[_quoted(_LIMIT + 1)]
        )
    )
    assert got == ("InvalidRequestException", _REFUSAL), (
        f"a {_LIMIT + 1}-character parameter was answered {got!r}"
    )

    pages = athena.get_paginator("list_query_executions").paginate(WorkGroup=workgroup)
    listed = [qid for page in pages for qid in page["QueryExecutionIds"]]
    assert listed == [query_id], (
        f"the workgroup lists {len(listed)} execution(s), expected only the at-limit query"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
