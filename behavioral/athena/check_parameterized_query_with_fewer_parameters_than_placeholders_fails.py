"""parameterized-query-with-fewer-parameters-than-placeholders-fails."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parameterized-query-with-fewer-parameters-than-placeholders-fails"
GROUP = "overly-permissive"
SERVICES = ["athena"]

_SQL = "SELECT ? AS left_side, ? AS right_side"
_TERMINAL = ("SUCCEEDED", "FAILED", "CANCELLED")
_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_MISMATCH_PREFIX = "INVALID_PARAMETER_USAGE: "
_MISMATCH_SUFFIX = ": Incorrect number of parameters: expected 2 but found 1"


def _drop_workgroup(athena, name: str) -> None:
    """Remove the check's workgroup; only its own not-found answer counts as already gone."""
    try:
        athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "InvalidRequestException" and err.get("Message") == "WorkGroup is not found.":
            return
        raise


def _settle(ctx, athena, query_id: str) -> dict:
    budget = min(240.0, (ctx.time_left() or 300.0) - 30.0)
    deadline = time.monotonic() + budget
    while True:
        status = athena.get_query_execution(QueryExecutionId=query_id)["QueryExecution"]["Status"]
        if status["State"] in _TERMINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"query {status['State']!r} after {budget:.0f}s, never terminal")
        time.sleep(1)


def _reported_error(athena, query_id: str) -> dict:
    """AthenaError of a failed query once its ErrorMessage is filled in, which may trail the state."""
    deadline = time.monotonic() + 30.0
    while True:
        status = athena.get_query_execution(QueryExecutionId=query_id)["QueryExecution"]["Status"]
        error = status.get("AthenaError", {})
        if error.get("ErrorMessage"):
            return error
        if time.monotonic() > deadline:
            raise AssertionError(f"the failed query's AthenaError stayed without a message: {error!r}")
        time.sleep(1)


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an accepted call raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call was accepted: {result!r}")


def _started(athena, workgroup: str, parameters: list) -> str:
    """Submit the placeholder query with ``parameters``; the returned id must be a UUID."""
    query_id = athena.start_query_execution(
        QueryString=_SQL, WorkGroup=workgroup, ExecutionParameters=parameters
    )["QueryExecutionId"]
    assert _QUERY_ID.fullmatch(query_id), (
        f"StartQueryExecution returned a {len(query_id)}-character QueryExecutionId, not a UUID"
    )
    return query_id


def _values(athena, query_id: str) -> list:
    rows = athena.get_query_results(QueryExecutionId=query_id)["ResultSet"]["Rows"]
    return [[cell.get("VarCharValue") for cell in row["Data"]] for row in rows]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A query with two `?` placeholders run with one ExecutionParameter fails with an
    invalid-parameter-usage error and serves no results, while the same text with two
    parameters runs and returns both values.
    """
    athena = ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-ath-paramcount-")
    athena.create_work_group(
        Name=workgroup,
        Description="sim2real parameter count mismatch",
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
            "ManagedQueryResultsConfiguration": {"Enabled": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda wg=workgroup: _drop_workgroup(athena, wg))

    control_id = _started(athena, workgroup, ["'east'", "'west'"])
    control = _settle(ctx, athena, control_id)
    assert control["State"] == "SUCCEEDED", f"two-parameter control ended {control!r}"
    values = _values(athena, control_id)
    assert values == [["left_side", "right_side"], ["east", "west"]], (
        f"two-parameter control returned {values!r}"
    )

    short_id = _started(athena, workgroup, ["'east'"])
    short = _settle(ctx, athena, short_id)
    assert short["State"] == "FAILED", f"one parameter for two placeholders ended {short!r}"
    error = _reported_error(athena, short_id)
    message = error["ErrorMessage"]
    assert message.startswith(_MISMATCH_PREFIX) and message.endswith(_MISMATCH_SUFFIX), (
        f"the failed query's AthenaError message is {message!r}, expected "
        f"{_MISMATCH_PREFIX!r}, the statement position, then {_MISMATCH_SUFFIX!r}"
    )

    got = _refusal(lambda: athena.get_query_results(QueryExecutionId=short_id))
    assert got == (
        "InvalidRequestException",
        "Query did not finish successfully. Final query state: FAILED",
    ), f"reading results of the failed query was answered {got!r}"

    retry_id = _started(athena, workgroup, ["'east'", "'north'"])
    assert len({control_id, short_id, retry_id}) == 3, (
        "the three submissions did not get three distinct QueryExecutionIds"
    )
    retry = _settle(ctx, athena, retry_id)
    assert retry["State"] == "SUCCEEDED", f"the query with both parameters ended {retry!r}"
    values = _values(athena, retry_id)
    assert values == [["left_side", "right_side"], ["east", "north"]], (
        f"the query with both parameters returned {values!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
