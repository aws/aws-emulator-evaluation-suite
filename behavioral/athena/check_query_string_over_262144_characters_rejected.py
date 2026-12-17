"""query-string-over-262144-characters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-string-over-262144-characters-rejected"
GROUP = "overly-permissive"
SERVICES = ["athena"]

_LIMIT = 262144
_TERMINAL = ("SUCCEEDED", "FAILED", "CANCELLED")
_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_REFUSAL = (
    "1 validation error detected: Value at 'queryString' failed to satisfy constraint: "
    f"Member must have length less than or equal to {_LIMIT}"
)


def _delete_workgroup(athena, name: str) -> None:
    """Tear the workgroup down with its executions; any answer but its own not-found raises."""
    try:
        athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "InvalidRequestException" and err.get("Message") == "WorkGroup is not found.":
            return
        raise


def _wait_done(ctx, athena, query_id: str) -> dict:
    budget = min(240.0, (ctx.time_left() or 300.0) - 30.0)
    deadline = time.monotonic() + budget
    while True:
        status = athena.get_query_execution(QueryExecutionId=query_id)["QueryExecution"]["Status"]
        if status["State"] in _TERMINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {status['State']!r} at the {budget:.0f}s bound")
        time.sleep(1)


def _refusal_of(fn) -> tuple:
    """Return the (code, message) refusing ``fn``; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the submission to be refused, it returned {result!r}")


def _padded_query(total_chars: int, answer: int) -> str:
    """A one-row SELECT padded with a block comment to exactly ``total_chars`` ASCII characters."""
    head = f"SELECT {answer} AS answer /* "
    tail = " */"
    return head + "p" * (total_chars - len(head) - len(tail)) + tail


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A query string of exactly 262144 characters runs and returns its row, and one of 262145
    characters is refused at submission, starting no execution in the workgroup.
    """
    athena = ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-ath-qlen-")
    athena.create_work_group(
        Name=workgroup,
        Description="sim2real query string length",
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
            "ManagedQueryResultsConfiguration": {"Enabled": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda wg=workgroup: _delete_workgroup(athena, wg))

    at_limit = _padded_query(_LIMIT, 1729)
    assert len(at_limit) == _LIMIT, f"built a {len(at_limit)}-character query"
    query_id = athena.start_query_execution(QueryString=at_limit, WorkGroup=workgroup)[
        "QueryExecutionId"
    ]
    assert _QUERY_ID.fullmatch(query_id), (
        f"StartQueryExecution returned a {len(query_id)}-character QueryExecutionId, not a UUID"
    )
    status = _wait_done(ctx, athena, query_id)
    assert status["State"] == "SUCCEEDED", f"the {_LIMIT}-character query ended {status!r}"
    rows = athena.get_query_results(QueryExecutionId=query_id)["ResultSet"]["Rows"]
    values = [[cell.get("VarCharValue") for cell in row["Data"]] for row in rows]
    assert values == [["answer"], ["1729"]], f"the {_LIMIT}-character query returned {values!r}"

    got = _refusal_of(
        lambda: athena.start_query_execution(
            QueryString=_padded_query(_LIMIT + 1, 1729), WorkGroup=workgroup
        )
    )
    assert got == ("InvalidRequestException", _REFUSAL), (
        f"a {_LIMIT + 1}-character query string was answered {got!r}"
    )

    pages = athena.get_paginator("list_query_executions").paginate(WorkGroup=workgroup)
    listed = [qid for page in pages for qid in page["QueryExecutionIds"]]
    assert listed == [query_id], (
        f"the workgroup lists {len(listed)} execution(s), expected only the at-limit query"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
