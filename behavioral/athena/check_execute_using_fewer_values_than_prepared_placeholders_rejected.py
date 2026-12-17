"""execute-using-fewer-values-than-prepared-placeholders-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-using-fewer-values-than-prepared-placeholders-rejected"
GROUP = "prepared-statements"
SERVICES = ["athena"]

_PREPARED = "SELECT ? * ? AS product"


def _owned_bucket(ctx) -> str:
    """A tagged bucket the workgroup writes results to, emptied and deleted at the end."""
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-athexec-").lower().replace("_", "-")[:63]
    location = {}
    if ctx.region != "us-east-1":
        location["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **location)

    def _remove() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                for item in page.get("Contents", []):
                    s3.delete_object(Bucket=name, Key=item["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_remove)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _settle(ctx, athena, qid: str) -> dict:
    """GetQueryExecution until SUCCEEDED, FAILED or CANCELLED."""
    left = ctx.time_left()
    budget = 180.0 if left is None else max(5.0, min(180.0, left - 30.0))
    stop_at = time.monotonic() + budget
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return status
        if time.monotonic() > stop_at:
            raise AssertionError(f"query still {status['State']} after {budget:.0f}s")
        time.sleep(1.5)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a successful answer: {answer!r}")


def _values(athena, qid: str) -> list[list[str | None]]:
    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    return [[c.get("VarCharValue") for c in r["Data"]] for r in rows]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """EXECUTE of a two-placeholder prepared statement with one USING value fails as a user
    error with no results; the same statement with two USING values returns their product.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/sql-execute.html
    """
    athena = ctx.client("athena")
    bucket = _owned_bucket(ctx)
    workgroup = ctx.unique_name("sim2real-athexec-wg-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"ResultConfiguration": {"OutputLocation": f"s3://{bucket}/out/"}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)
    )

    statement = ctx.unique_name("mult_").replace("-", "_")
    athena.create_prepared_statement(
        StatementName=statement, WorkGroup=workgroup, QueryStatement=_PREPARED
    )
    ctx.on_cleanup(
        lambda: athena.delete_prepared_statement(StatementName=statement, WorkGroup=workgroup)
    )

    ok = athena.start_query_execution(
        QueryString=f"EXECUTE {statement} USING 6, 7", WorkGroup=workgroup
    )["QueryExecutionId"]
    ok_status = _settle(ctx, athena, ok)
    assert ok_status["State"] == "SUCCEEDED", f"EXECUTE with two values failed: {ok_status!r}"
    got = _values(athena, ok)
    assert got == [["product"], ["42"]], f"6 * 7 must read back as 42, got {got!r}"

    using = ["6"]
    short = athena.start_query_execution(
        QueryString=f"EXECUTE {statement} USING {', '.join(using)}", WorkGroup=workgroup
    )["QueryExecutionId"]
    short_status = _settle(ctx, athena, short)
    assert short_status["State"] == "FAILED", (
        f"one USING value for two placeholders must fail, got {short_status!r}"
    )
    reason = short_status.get("StateChangeReason") or ""
    want = (
        "INVALID_PARAMETER_USAGE: line 1:1: Incorrect number of parameters: "
        f"expected {_PREPARED.count('?')} but found {len(using)}"
    )
    assert reason == want, (
        f"StateChangeReason must be {want!r}, got {reason!r}"
    )
    err = short_status.get("AthenaError") or {}
    assert err.get("ErrorCategory") == 2, f"a missing USING value is a user error (2), got {err!r}"
    assert err.get("Retryable") is False, f"a missing USING value is not retryable, got {err!r}"

    got_err = _refusal(lambda: athena.get_query_results(QueryExecutionId=short))
    assert got_err == (
        "InvalidRequestException", "Query did not finish successfully. Final query state: FAILED"
    ), f"the failed EXECUTE must expose no result set, got {got_err!r}"

    kept = athena.get_prepared_statement(StatementName=statement, WorkGroup=workgroup)
    assert kept["PreparedStatement"]["QueryStatement"] == _PREPARED, (
        f"the failed EXECUTE must leave the statement as prepared, "
        f"got {kept['PreparedStatement']!r}"
    )

    redo = athena.start_query_execution(
        QueryString=f"EXECUTE {statement} USING 6, 9", WorkGroup=workgroup
    )["QueryExecutionId"]
    redo_status = _settle(ctx, athena, redo)
    assert redo_status["State"] == "SUCCEEDED", (
        f"the statement must still execute with both values, got {redo_status!r}"
    )
    got = _values(athena, redo)
    assert got == [["product"], ["54"]], f"6 * 9 must read back as 54, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
