"""batch-get-query-execution-mixed-batch-refuses-each-unknown-entry-by-id."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-query-execution-mixed-batch-refuses-each-unknown-entry-by-id"
GROUP = "query-execution"
SERVICES = ["athena"]

_ABSENT_A = "3f6e2b9d-1c84-4a7e-b5d0-8e29a4c71f36"
_ABSENT_B = "c95a0d14-7b3e-4e62-9f8a-41d6b2e07c5a"
_MALFORMED = "sim2real-execution-that-was-never-started"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the batch to be refused, it answered {answer!r}")


def _finished(athena, qid: str, budget_s: float) -> dict:
    """The execution once it leaves QUEUED and RUNNING; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        execution = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if execution["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return execution
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {execution['Status']['State']!r} after {budget_s}s")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch mixing real and unknown execution ids returns each real one and lists every unknown
    id once among the unprocessed entries with its own code and message; with no real id left in
    the same batch, the whole call is refused.
    """
    athena = ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-behav-athena-mixbatch-")
    athena.create_work_group(
        Name=workgroup,
        Description="sim2real batch lookup work group",
        Configuration={
            "ManagedQueryResultsConfiguration": {"Enabled": True},
            "EnforceWorkGroupConfiguration": True,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    statements = {"SELECT 17 AS seventeen": None, "SELECT 'lookup' AS word": None}
    for sql in statements:
        statements[sql] = athena.start_query_execution(QueryString=sql, WorkGroup=workgroup)[
            "QueryExecutionId"
        ]
    budget_s = max(30.0, min(180.0, ctx.time_left() - 60))
    finished = {qid: _finished(athena, qid, budget_s) for qid in statements.values()}
    states = {qid: e["Status"]["State"] for qid, e in finished.items()}
    assert set(states.values()) == {"SUCCEEDED"}, f"the setup queries ended {states!r}"
    real = list(statements.values())

    control = athena.batch_get_query_execution(QueryExecutionIds=real)
    assert control["UnprocessedQueryExecutionIds"] == [], (
        f"a batch of two finished executions left {control['UnprocessedQueryExecutionIds']!r} unprocessed"
    )
    assert sorted(e["QueryExecutionId"] for e in control["QueryExecutions"]) == sorted(real), (
        f"the control batch returned {[e['QueryExecutionId'] for e in control['QueryExecutions']]!r}"
    )

    requested = [_ABSENT_A, real[0], _MALFORMED, real[1], _ABSENT_B]
    mixed = athena.batch_get_query_execution(QueryExecutionIds=requested)

    returned = [e["QueryExecutionId"] for e in mixed["QueryExecutions"]]
    assert sorted(returned) == sorted(real), f"the mixed batch returned executions {returned!r}"
    for entry in mixed["QueryExecutions"]:
        qid = entry["QueryExecutionId"]
        independent = finished[qid]
        assert (entry["Query"], entry["WorkGroup"], entry["Status"]["State"]) == (
            independent["Query"], workgroup, "SUCCEEDED"
        ), f"the batch entry for a real execution reads {entry!r}, GetQueryExecution read {independent!r}"

    refused = mixed["UnprocessedQueryExecutionIds"]
    refused_ids = [u.get("QueryExecutionId") for u in refused]
    assert sorted(refused_ids) == sorted([_ABSENT_A, _MALFORMED, _ABSENT_B]), (
        f"the unprocessed entries name {refused_ids!r}"
    )
    by_id = {u["QueryExecutionId"]: u for u in refused}
    for qid in (_ABSENT_A, _MALFORMED, _ABSENT_B):
        got = (by_id[qid].get("ErrorCode"), by_id[qid].get("ErrorMessage"))
        assert got == ("QUERY_EXECUTION_NOT_FOUND", f"QueryExecution {qid} was not found"), (
            f"the unprocessed entry for one unknown id carries {got!r}"
        )

    code, message = _refusal(
        lambda: athena.batch_get_query_execution(QueryExecutionIds=[_ABSENT_A, _MALFORMED, _ABSENT_B])
    )
    assert (code, message) == (
        "InvalidRequestException", "At least one valid query execution Id is required."
    ), f"a batch with no real execution id was refused with {(code, message)!r}"

    reread = athena.batch_get_query_execution(QueryExecutionIds=[real[1], _ABSENT_B])
    assert [e["QueryExecutionId"] for e in reread["QueryExecutions"]] == [real[1]], (
        f"the neighbour batch returned {[e['QueryExecutionId'] for e in reread['QueryExecutions']]!r}"
    )
    assert [u.get("QueryExecutionId") for u in reread["UnprocessedQueryExecutionIds"]] == [_ABSENT_B], (
        f"the neighbour batch left {reread['UnprocessedQueryExecutionIds']!r} unprocessed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
