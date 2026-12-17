"""like-escape-of-two-characters-fails-the-query."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "like-escape-of-two-characters-fails-the-query"
GROUP = "data-plane"
SERVICES = ["athena"]


def _workgroup_gone(athena, name: str):
    def undo() -> None:
        try:
            athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise
    return undo


def _settle(ctx, athena, sql: str, wg: str) -> tuple[str, dict]:
    """Start ``sql`` and wait for its terminal status."""
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=wg)["QueryExecutionId"]
    assert len(qid) == 36 and qid.count("-") == 4, f"QueryExecutionId {qid!r} is not a UUID"
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, min(200.0, (left or 200.0) - 30.0))
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return qid, status
        if time.monotonic() > deadline:
            raise AssertionError(f"{sql!r} stayed {status['State']!r} past its wait")
        time.sleep(1.0)


def _error_code(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """LIKE ... ESCAPE takes exactly one escape character: '!' matches a literal percent sign,
    while '!!' fails the query as a user error and the failed query serves no results.
    """
    athena = ctx.client("athena")
    wg = ctx.unique_name("sim2real-escape-")
    athena.create_work_group(
        Name=wg,
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
            "ManagedQueryResultsConfiguration": {"Enabled": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_workgroup_gone(athena, wg))

    control_sql = "SELECT 'a%' LIKE 'a!%' ESCAPE '!' AS hit, 'ab' LIKE 'a!%' ESCAPE '!' AS miss"
    control_id, control = _settle(ctx, athena, control_sql, wg)
    assert control["State"] == "SUCCEEDED", (
        f"the one-character ESCAPE query ended {control['State']!r}: "
        f"{control.get('StateChangeReason')!r}"
    )
    rows = athena.get_query_results(QueryExecutionId=control_id)["ResultSet"]["Rows"]
    values = [[d.get("VarCharValue") for d in r["Data"]] for r in rows]
    assert values == [["hit", "miss"], ["true", "false"]], (
        f"the escaped percent sign matched as {values!r}, expected hit=true, miss=false"
    )

    bad_id, bad = _settle(
        ctx, athena, "SELECT 'a%' LIKE 'a!%' ESCAPE '!!' AS hit", wg
    )
    assert bad["State"] == "FAILED", (
        f"a two-character ESCAPE ended {bad['State']!r}, expected FAILED"
    )
    reason = bad.get("StateChangeReason")
    assert reason == "INVALID_FUNCTION_ARGUMENT: Escape string must be a single character", (
        f"the failure reason was {reason!r}"
    )
    err = bad.get("AthenaError", {})
    assert err.get("ErrorCategory") == 2 and err.get("Retryable") is False, (
        f"AthenaError was {err!r}, expected a non-retryable user error (category 2)"
    )

    got = _error_code(lambda: athena.get_query_results(QueryExecutionId=bad_id))
    unfinished = "Query did not finish successfully. Final query state: FAILED"
    assert got == ("InvalidRequestException", unfinished), (
        f"reading results of the failed query gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
